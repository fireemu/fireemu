static const char kConcurrencyHint[] =
    "hint: function concurrency limit reached (functions.maxGlobalConcurrency = %" PRIu64 "). "
    "Increase functions.maxGlobalConcurrency in fireemu.toml to run more functions concurrently.\n";

#define RT_STREAM_IF_CHUNKED 3U

/* --- Non-Blocking Upstream HTTP Proxy (`onRequest` & `onCall`) --- */

/* How much of a chunked body has arrived, for a body forwarded while it streams: `complete_wire` bytes hold
 * `complete_decoded` data bytes in whole chunks, and the chunk after them has `partial_data` of its data bytes so far. */
typedef struct {
  size_t complete_wire;
  size_t complete_decoded;
  size_t partial_data;
  /* The zero-size last chunk has been read; only the trailer section (or its terminating empty line) remains. */
  bool last_chunk_seen;
} rt_chunk_progress_t;

/* RFC 9112 §7.1 chunked body validator and optional decoder:
 *   0 = valid prefix so far, need more bytes (`progress_opt` set if non-NULL)
 *   1 = complete valid chunked body (`*out_wire_consumed` set; `decoded_opt` populated if non-NULL)
 *  -1 = malformed chunked encoding */
static int rt_parse_chunked_body(const uint8_t *body,
                                 size_t body_len,
                                 fn_dynbuf_t *decoded_opt,
                                 size_t *out_wire_consumed,
                                 rt_chunk_progress_t *progress_opt) {
  size_t pos = 0U;
  size_t total_decoded = 0U;
  if (progress_opt != NULL) memset(progress_opt, 0, sizeof(*progress_opt));
  for (;;) {
    if (progress_opt != NULL) {
      progress_opt->complete_wire = pos;
      progress_opt->complete_decoded = total_decoded;
    }
    size_t line_end = pos;
    uint32_t line = femu_fn_rt_crlf_scan(body, body_len, pos, pos, 256U, &line_end);
    if (line != 1U) return line == 0U ? 0 : -1;

    size_t hex_end = femu_fn_rt_hex_end(body, pos, line_end);
    uint64_t chunk_sz = 0U;
    if (!femu_fn_rt_hex_size(body, pos, hex_end, FEMU_FN_MAX_RESPONSE_BYTES, &chunk_sz)) return -1;
    size_t ext_at = hex_end;
    if (!femu_fn_rt_chunk_ext_ok(body, hex_end, line_end, &ext_at)) return -1;

    pos = line_end + 2U;
    if (chunk_sz > 0U) {
      uint32_t room = femu_fn_rt_chunk_room(total_decoded, chunk_sz, body_len - pos, FEMU_FN_MAX_RESPONSE_BYTES);
      if (room == 0U) return -1;
      if (room == 1U) {
        if (progress_opt != NULL) progress_opt->partial_data = (size_t)femu_fn_rt_clip(body_len - pos, chunk_sz);
        return 0;
      }
      if (!femu_fn_rt_crlf_at(body, body_len, pos + (size_t)chunk_sz)) return -1;
      if (decoded_opt) {
        fn_db_append(decoded_opt, (const char *)(body + pos), (size_t)chunk_sz);
        if (decoded_opt->oom) return -1;
      }
      total_decoded += (size_t)chunk_sz;
      pos += (size_t)chunk_sz + 2U;
    } else {
      if (progress_opt != NULL) progress_opt->last_chunk_seen = true;
      /* Parse optional trailer-section terminated by CRLF */
      size_t trailer_start = pos;
      for (;;) {
        if (body_len - pos < 2U) return 0;
        if (femu_fn_rt_crlf_at(body, body_len, pos)) {
          pos += 2U;
          if (out_wire_consumed) *out_wire_consumed = pos;
          return 1;
        }
        size_t tr_end = pos;
        uint32_t field = femu_fn_rt_crlf_scan(body, body_len, pos, trailer_start, 16384U, &tr_end);
        if (field != 1U) return field == 0U ? 0 : -1;
        if (femu_fn_rt_find_byte(body, pos, tr_end, (uint8_t)':') == tr_end) return -1;
        pos = tr_end + 2U;
      }
    }
  }
}

typedef struct {
  uint16_t status_code;
  size_t header_end;
  bool has_content_length;
  size_t content_length;
  bool is_chunked;
} rt_http_resp_hdr_t;

/* Parses HTTP/1.x status line and framing headers (`Content-Length` / `Transfer-Encoding: chunked`):
 *   0 = need more header bytes
 *   1 = valid header block parsed into `*out_hdr`
 *  -1 = malformed status line or conflicting/invalid framing headers */
static int rt_parse_http_resp_headers(const uint8_t *buf, size_t len, rt_http_resp_hdr_t *out_hdr) {
  memset(out_hdr, 0, sizeof(*out_hdr));
  out_hdr->header_end = femu_fn_rt_head_end(buf, len);
  int32_t prefix = femu_fn_rt_head_prefix(len, out_hdr->header_end);
  if (prefix <= 0) return prefix;

  size_t first_crlf = 0U;
  if (!femu_fn_rt_line_scan(buf, 0U, out_hdr->header_end, &first_crlf)) return -1;
  uint32_t st = femu_fn_rt_status_code(buf, first_crlf);
  if (st == 0U) return -1;
  out_hdr->status_code = (uint16_t)st;

  size_t line_start = first_crlf + 2U;
  while (line_start + 2U <= out_hdr->header_end) {
    size_t crlf = line_start;
    if (!femu_fn_rt_line_scan(buf, line_start, out_hdr->header_end, &crlf)) return -1;
    size_t colon = femu_fn_rt_find_byte(buf, line_start, crlf, (uint8_t)':');
    int32_t shape = femu_fn_rt_field_shape(line_start, crlf, colon);
    if (shape == 0) break;
    if (shape < 0) return -1;
    size_t voff = femu_fn_rt_skip_ows(buf, colon + 1U, crlf);
    size_t vend = femu_fn_rt_trim_ows(buf, voff, crlf);
    size_t name_len = colon - line_start;
    const uint8_t *name = buf + line_start;

    if (femu_fn_rt_ascii_ieq(name, name_len, RT_LIT("content-length"))) {
      uint64_t cl = 0U;
      bool parsed = vend - voff <= 16U && femu_svc_decimal_bounded(buf, voff, vend, FEMU_FN_MAX_RESPONSE_BYTES, &cl);
      if (!femu_fn_rt_content_length(parsed, out_hdr->has_content_length, out_hdr->content_length, cl)) return -1;
      out_hdr->has_content_length = true;
      out_hdr->content_length = (size_t)cl;
    } else if (femu_fn_rt_ascii_ieq(name, name_len, RT_LIT("transfer-encoding"))) {
      if (!femu_fn_rt_ascii_ieq(buf + voff, vend - voff, RT_LIT("chunked"))) {
        return -1;
      }
      out_hdr->is_chunked = true;
    }
    line_start = crlf + 2U;
  }

  if (out_hdr->is_chunked && out_hdr->has_content_length) {
    return -1;
  }
  return 1;
}

/* Parses the upstream head once it has arrived (after dropping any interim `1xx` heads). `false` while it has not, or
 * when it is malformed (`framing_error`). */
static bool rt_parse_upstream_head(femu_fn_http_proxy_t *px) {
  if (px->framing_error) return false;
  if (!px->headers_parsed) {
    for (size_t interim = femu_fn_http_interim_head_len(px->resp_buf, px->resp_len); interim > 0U;
         interim = femu_fn_http_interim_head_len(px->resp_buf, px->resp_len)) {
      memmove(px->resp_buf, px->resp_buf + interim, px->resp_len - interim);
      px->resp_len -= interim;
    }
    rt_http_resp_hdr_t hdr;
    int hrc = rt_parse_http_resp_headers(px->resp_buf, px->resp_len, &hdr);
    if (hrc == 0) return false;
    if (hrc < 0) {
      px->framing_error = true;
      return false;
    }
    px->headers_parsed = true;
    px->header_end = hdr.header_end;
    px->has_content_length = hdr.has_content_length;
    px->content_length = hdr.content_length;
    px->is_chunked = hdr.is_chunked;
    px->status_code = hdr.status_code;
    px->no_body_status = femu_fn_rt_no_body(px->req_is_head, hdr.status_code);
  }
  return true;
}

static bool rt_parse_upstream_response_complete(femu_fn_http_proxy_t *px, rt_chunk_progress_t *progress) {
  if (!rt_parse_upstream_head(px)) return false;
  uint32_t framing = femu_fn_rt_framing(px->no_body_status, px->has_content_length, px->is_chunked);
  if (framing == 0U) {
    px->framed_total_len = px->header_end;
    return true;
  }
  if (framing == 1U) {
    uint64_t total = 0U;
    if (!femu_fn_rt_length_frame(px->resp_len, px->header_end, px->content_length, &total)) return false;
    px->framed_total_len = (size_t)total;
    return true;
  }
  if (framing == 2U) {
    size_t consumed = 0U;
    int crc = rt_parse_chunked_body(
        px->resp_buf + px->header_end, px->resp_len - px->header_end, NULL, &consumed, progress);
    if (crc < 0) {
      px->framing_error = true;
      return false;
    }
    if (crc == 1) {
      px->framed_total_len = px->header_end + consumed;
      return true;
    }
  }
  return false;
}

static bool rt_head_field(const uint8_t *buf, size_t header_end, const char *name, size_t index, femu_slice_t *out);

/* Strict: a `204`, or an answer relayed as a stream, that names no `Content-Type` gets `text/html` (reference `http.rs`
 * `strict_default_content_type`, recorded from production's front end). The field goes in before the blank line that
 * ends the head; nothing of the answer may have been relayed yet. On an allocation failure the answer stays untyped. */
static void rt_strict_default_content_type(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px) {
  static const char k_field[] = "Content-Type: text/html\r\n";
  const size_t add = sizeof(k_field) - 1U;
  femu_slice_t existing;
  if (!femu_fn_rt_default_type(rt_strict(rt), px->status_code, px->streaming) ||
      rt_head_field(px->resp_buf, px->header_end, "content-type", 0U, &existing)) {
    return;
  }
  /* Sized to exactly what it holds; the upstream reader grows it again from `resp_cap` when more arrives. */
  uint64_t slot, cap;
  if (!femu_fn_rt_type_insert(px->resp_len, px->header_end, add, SIZE_MAX, &slot, &cap)) return;
  uint8_t *grown = (uint8_t *)realloc(px->resp_buf, (size_t)cap);
  if (grown == NULL) return;
  px->resp_buf = grown;
  px->resp_cap = (size_t)cap;
  size_t at = (size_t)slot;
  memmove(px->resp_buf + at + add, px->resp_buf + at, px->resp_len - at);
  memcpy(px->resp_buf + at, k_field, add);
  px->header_end += add;
  px->resp_len = (size_t)cap;
  /* A complete buffered answer has its framed length already; a stream's is measured later (`rt_stream_scan`). */
  if (!px->streaming) px->framed_total_len += add;
}

/* Keep offsets in the original runner buffer even when the outgoing head changes length. */
static void rt_relay_http(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px, size_t from, size_t end, bool close_after) {
  femu_conn_t *c = px->client_conn;
  if (!from && px->send_head) {
    if (!femu_fn_rt_head_relayable(px->header_end, end) ||
        !px->send_head(rt->srv, c, px->rewrite_path, px->rewrite_options, px->status_code,
                       femu_slice_from_bytes(px->resp_buf, px->header_end))) {
      (void)femu_server_send_conn_raw(rt->srv, c, NULL, 0U, true);
      return;
    }
    if (!px->active || !femu_fn_rt_relay_owner(px->resp_buf != NULL, px->client_conn == c, px->header_end, end) ||
        !c->active) return;
    from = px->header_end;
  }
  size_t length;
  if (femu_fn_rt_relay_span(from, end, close_after, &length))
    (void)femu_server_send_conn_raw(rt->srv, c, px->resp_buf + from, length, close_after);
}

static void rt_complete_http_proxy(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px) {
  char outcome[32];
  snprintf(outcome, sizeof(outcome), "http %u", (unsigned)px->status_code);
  rt_ui_history_http(rt, px, outcome);
  if (!px->streaming) rt_strict_default_content_type(rt, px);
  femu_conn_t *c = px->client_conn;
  bool close_after = femu_fn_rt_close_after(px->client_keep_alive, px->has_content_length, px->is_chunked,
                                            px->no_body_status);
  size_t wire_len = (size_t)femu_fn_rt_wire_len(px->framed_total_len, px->resp_len);
  size_t from = (size_t)femu_fn_rt_clip(px->relayed_len, wire_len); /* What a stream already relayed */
  if (c && c->active) {
    /* A header flush must not close a half-closed client before the body is queued. */
    rt_relay_http(rt, px, from, wire_len, close_after);
    if (c->active) {
      c->paused_fn_proxy = false;
      femu_server_resume_conn(rt->srv, c);
    }
  }
  rt_proxy_close_slot(rt, px);
}

static void rt_fail_http_proxy(femu_fn_runtime_t *rt,
                               femu_fn_http_proxy_t *px,
                               uint16_t status,
                               const char *reason,
                               const char *json_err) {
  femu_conn_t *c = px->client_conn;
  bool ka = px->client_keep_alive;
  char orig_copy[256];
  size_t orig_len = (size_t)femu_fn_rt_whole_or_none(px->client_origin_len, sizeof(orig_copy));
  if (orig_len > 0U) memcpy(orig_copy, px->client_origin, orig_len);
  bool empty_response = px->resp_len == 0U && status == 502U;
  rt_proxy_close_slot(rt, px);
  if (c && c->active) {
    c->paused_fn_proxy = false;
    if (empty_response) {
      rt_bad_runner_response(rt, c, ka);
      femu_server_resume_conn(rt->srv, c);
      return;
    }
    femu_server_send_conn_json_cors(
        rt->srv,
        c,
        status,
        reason,
        femu_slice_from_bytes((const uint8_t *)orig_copy, orig_len),
        json_err,
        ka);
    femu_server_resume_conn(rt->srv, c);
  }
}

/* Ends an exchange whose head the caller may already have: nothing more is sent and its connection is closed, so the
 * caller sees the body stop before its end (reference `pump_stream`: a stream's terminal error aborts the response
 * body; a caller that went away gets nothing more). The runner sees its connection closed. */
static void rt_drop_streamed_proxy(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px) {
  femu_conn_t *c = px->client_conn;
  rt_proxy_close_slot(rt, px);
  if (c && c->active) {
    c->paused_fn_proxy = false;
    (void)femu_server_send_conn_raw(rt->srv, c, NULL, 0U, true);
  }
}

/* The `index`-th field `name` of the upstream head, its value without surrounding blanks. */
static bool rt_head_field(const uint8_t *buf, size_t header_end, const char *name, size_t index, femu_slice_t *out) {
  size_t name_len = strlen(name);
  size_t seen = 0U;
  const uint8_t *status_end = (const uint8_t *)memchr(buf, '\n', header_end);
  if (status_end == NULL) return false;
  size_t pos = (size_t)(status_end - buf) + 1U;
  while (pos < header_end) {
    const uint8_t *nl = (const uint8_t *)memchr(buf + pos, '\n', header_end - pos);
    if (nl == NULL) break;
    size_t end = (size_t)(nl - buf);
    size_t line_end = femu_fn_rt_field_line_end(buf, pos, end);
    size_t start;
    if (femu_fn_rt_field_value(buf, pos, line_end, name_len, &start) &&
        femu_fn_rt_ascii_ieq(buf + pos, name_len, (const uint8_t *)name, name_len) && seen++ == index) {
      size_t v = femu_fn_rt_skip_ows(buf, start, line_end);
      line_end = femu_fn_rt_trim_ows(buf, v, line_end);
      *out = femu_slice_from_bytes(buf + v, line_end - v);
      return true;
    }
    pos = end + 1U;
  }
  return false;
}

/* Whether the answer gets the callable stream's rules (reference `forward_stream_body` `strict_stream_checks`): always
 * for a callable, and for negotiated HTTP streaming when the answer's first `Content-Type` is an event stream. */
static bool rt_stream_strict_checks(const femu_fn_http_proxy_t *px) {
  if (px->stream_policy == RT_STREAM_CALLABLE) return true;
  femu_slice_t ct;
  if (!rt_head_field(px->resp_buf, px->header_end, "content-type", 0U, &ct) || !femu_fn_rt_field_text(ct.ptr, ct.len)) {
    return false;
  }
  size_t end, cut;
  size_t start = femu_fn_rt_media_span(ct.ptr, 0U, ct.len, &end, &cut);
  return femu_fn_rt_ascii_ieq(ct.ptr + start, end - start, RT_LIT("text/event-stream"));
}

/* Whether any `Content-Encoding` field of the answer is other than `identity` (an unrenderable one counts). */
static bool rt_stream_encoded(const femu_fn_http_proxy_t *px) {
  femu_slice_t v;
  for (size_t i = 0U; rt_head_field(px->resp_buf, px->header_end, "content-encoding", i, &v); i++) {
    if (!femu_fn_rt_field_text(v.ptr, v.len) || !femu_fn_rt_ascii_ieq(v.ptr, v.len, RT_LIT("identity"))) return true;
  }
  return false;
}

/* Starts relaying a streamed answer whose head has arrived. `false` when it is refused instead (a `502` with the text
 * the reference's `simple(BAD_GATEWAY, ...)` answers); the slot is then closed. */
static bool rt_begin_stream(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px) {
  bool negotiated = px->stream_policy != RT_STREAM_IF_CHUNKED;
  bool strict = negotiated && rt_stream_strict_checks(px);
  size_t budget;
  if (!femu_fn_rt_open_stream(strict, strict && rt_stream_encoded(px), RT_MAX_STREAMED_RESPONSE_BYTES,
                              FEMU_FN_MAX_RESPONSE_BYTES, &budget)) {
    static const char k_refusal[] = "refusing a streamed response with a non-identity content encoding";
    femu_conn_t *c = px->client_conn;
    bool ka = px->client_keep_alive;
    rt_proxy_close_slot(rt, px);
    if (c && c->active) {
      c->paused_fn_proxy = false;
      rt_send_http_text(rt, c, 502U, "Bad Gateway", "text/plain; charset=utf-8", k_refusal, sizeof(k_refusal) - 1U, ka);
      femu_server_resume_conn(rt->srv, c);
    }
    return false;
  }
  px->streaming = true;
  px->stream_limit = budget;
  if (negotiated) rt_strict_default_content_type(rt, px);
  return true;
}

/* How far a streamed body has come: whether it is complete (`framed_total_len` set) and how many of its data bytes have
 * arrived. `false` on malformed framing. A close-delimited body completes only at the upstream's end. */
static bool rt_stream_scan(femu_fn_http_proxy_t *px, bool *out_complete, size_t *out_seen) {
  size_t body_len = px->resp_len - px->header_end;
  *out_complete = false;
  *out_seen = body_len;
  uint32_t framing = femu_fn_rt_framing(px->no_body_status, px->has_content_length, px->is_chunked);
  if (framing == 0U) {
    px->framed_total_len = px->header_end;
    *out_complete = true;
    *out_seen = 0U;
  } else if (framing == 1U) {
    uint64_t total = 0U;
    if (femu_fn_rt_length_frame(px->resp_len, px->header_end, px->content_length, &total)) {
      px->framed_total_len = (size_t)total;
      *out_complete = true;
      *out_seen = px->content_length;
    }
  } else if (framing == 2U) {
    rt_chunk_progress_t progress;
    size_t consumed = 0U;
    size_t offset, remaining, next;
    if (!femu_fn_rt_chunk_window(px->resp_len, px->header_end, px->chunk_scan_off, &offset, &remaining)) return false;
    int crc = rt_parse_chunked_body(px->resp_buf + offset, remaining, NULL, &consumed, &progress);
    if (crc < 0 || !femu_fn_rt_chunk_progress(px->chunk_decoded, progress.complete_decoded, progress.partial_data,
                                              body_len, &next, out_seen)) return false;
    if (crc == 1) {
      px->framed_total_len = offset + consumed;
      *out_complete = true;
    } else {
      px->chunk_scan_off += progress.complete_wire;
      px->chunk_decoded = next;
    }
  }
  return true;
}

/* Relays what arrived since the last call, and ends the exchange once the answer is complete. A body past the limit,
 * with broken framing or cut short by the runner is dropped (reference `StreamCompletion::TooLarge` and `Upstream`). */
static void rt_pump_stream(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px, bool upstream_ended) {
  bool complete = false;
  size_t seen = 0U;
  bool scanned = rt_stream_scan(px, &complete, &seen);
  uint32_t step = femu_fn_rt_stream_step(scanned, seen, px->stream_limit, complete, upstream_ended,
                                         px->has_content_length || px->is_chunked);
  if (step == 0U) {
    rt_drop_streamed_proxy(rt, px);
    return;
  }
  if (step == 2U) px->framed_total_len = px->resp_len;
  if (step != 3U) {
    rt_complete_http_proxy(rt, px);
    return;
  }
  femu_conn_t *c = px->client_conn;
  if (px->resp_len > px->relayed_len && c && c->active) {
    size_t from = px->relayed_len;
    px->relayed_len = px->resp_len;
    rt_relay_http(rt, px, from, px->resp_len, false);
  }
}

static void rt_on_proxy_io(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px, uint32_t events) {
  if (!px->active) return;

  if ((events & FEMU_EV_WRITE) != 0U && px->req_pos < px->req_len) {
    while (px->req_pos < px->req_len) {
      ssize_t w = write(px->fd, px->req_buf + px->req_pos, px->req_len - px->req_pos);
      uint32_t wrote = femu_fn_rt_write_step((int64_t)w, w < 0 && errno == EINTR,
                                             w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
      if (wrote == 1U) continue;
      if (wrote == 2U) break;
      if (wrote == 3U) {
        rt_fail_http_proxy(rt, px, 502U, "Bad Gateway", "{\"error\":\"upstream write failed\"}");
        return;
      }
      px->req_pos += (size_t)w;
    }
    if (px->req_pos == px->req_len) {
      (void)femu_event_loop_mod(&rt->srv->loop, px->fd, FEMU_EV_READ, px);
    }
  }

  if ((events & (FEMU_EV_READ | FEMU_EV_EOF | FEMU_EV_ERROR)) != 0U) {
    uint8_t tmp[16384];
    for (;;) {
      ssize_t r = read(px->fd, tmp, sizeof(tmp));
      uint32_t got = femu_fn_rt_read_step((int64_t)r, r < 0 && errno == EINTR,
                                          r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
      if (got == 1U) continue;
      if (got == 2U) break;
      if (got == 3U) {
        if (px->streaming) {
          rt_drop_streamed_proxy(rt, px);
        } else {
          rt_fail_http_proxy(rt, px, 502U, "Bad Gateway", "{\"error\":\"upstream read failed\"}");
        }
        return;
      }
      if (got == 4U && px->streaming) {
        rt_pump_stream(rt, px, true);
        return;
      }
      if (got == 4U) {
        /* Only close-delimited responses (no `Content-Length` and no `Transfer-Encoding: chunked`)
         * are complete on upstream EOF. Framed responses that hit EOF early were truncated! */
        if (femu_fn_rt_eof_completes(px->resp_len, px->headers_parsed, px->framing_error, px->has_content_length,
                                     px->is_chunked)) {
          px->framed_total_len = px->resp_len;
          rt_complete_http_proxy(rt, px);
        } else {
          rt_fail_http_proxy(
              rt, px, 502U, "Bad Gateway", "{\"error\":\"upstream truncated response\"}");
        }
        return;
      }

      uint64_t ncap = px->resp_cap;
      uint32_t room = femu_fn_rt_grow_cap(px->resp_len, (uint64_t)r, px->resp_cap, 8192U, FEMU_FN_MAX_RESPONSE_BYTES, &ncap);
      if (room == 2U && px->streaming) {
        rt_drop_streamed_proxy(rt, px);
        return;
      }
      if (room == 2U) {
        rt_fail_http_proxy(
            rt, px, 502U, "Bad Gateway", "{\"error\":\"function response exceeded 64 MiB limit\"}");
        return;
      }

      if (room == 1U) {
        uint8_t *nb = (uint8_t *)realloc(px->resp_buf, (size_t)ncap);
        if (!nb && px->streaming) {
          rt_drop_streamed_proxy(rt, px);
          return;
        }
        if (!nb) {
          rt_fail_http_proxy(rt, px, 500U, "Internal Server Error", "{\"error\":\"out of memory\"}");
          return;
        }
        px->resp_buf = nb;
        px->resp_cap = (size_t)ncap;
      }
      memcpy(px->resp_buf + px->resp_len, tmp, (size_t)r);
      px->resp_len += (size_t)r;

      if (!px->streaming) {
        /* Wait for a complete first chunk before committing an unsolicited stream.
         * An earlier EOF can still return 502 and preserve the client connection. */
        rt_chunk_progress_t progress = {0};
        bool negotiated = px->stream_policy == RT_STREAM_CALLABLE || px->stream_policy == RT_STREAM_PROGRESSIVE_SSE;
        if (!negotiated && rt_parse_upstream_response_complete(px, &progress)) {
          rt_complete_http_proxy(rt, px);
          return;
        }
        /* A FIN before the first chunk leaves the read side open. Buffer the remaining chunks so
         * the next tick cannot mistake that earlier FIN for a stream cancellation. */
        bool buffer_after_fin = !negotiated && px->client_conn && px->client_conn->peer_eof;
        if (!buffer_after_fin && px->stream_policy != RT_STREAM_NONE && rt_parse_upstream_head(px) &&
            femu_fn_rt_relay(negotiated, progress.complete_wire > 0U, px->no_body_status) &&
            !rt_begin_stream(rt, px)) return;
      }
      if (px->streaming) {
        rt_pump_stream(rt, px, false);
        if (!px->active) return;
        continue;
      }
      if (px->framing_error) {
        rt_fail_http_proxy(
            rt, px, 502U, "Bad Gateway", "{\"error\":\"malformed upstream HTTP response\"}");
        return;
      }
    }
  }
}

/* Sends a response whose body is not JSON, or that carries no `Content-Type` at all
 * (`content_type == NULL`). The body is bytes this runtime chose; nothing in it becomes a header. */
static void rt_send_http_text(femu_fn_runtime_t *rt,
                              femu_conn_t *c,
                              uint16_t status,
                              const char *reason,
                              const char *content_type,
                              const char *body,
                              size_t body_len,
                              bool keep_alive) {
  if (c == NULL || !c->active) return;
  femu_arena_t tmp;
  femu_slice_t wire;
  if (!femu_arena_init(&tmp, body_len + 512U)) return;
  if (femu_http1_format_response_head(&tmp,
                                      status,
                                      reason,
                                      content_type,
                                      NULL,
                                      0U,
                                      body_len,
                                      keep_alive,
                                      &wire)) {
    c->close_after_write = (bool)(c->close_after_write | !keep_alive);
    femu_slice_t wire_body = {(const uint8_t *)body, (size_t)!c->http1_is_head * body_len};
    (void)femu_server_queue_response(rt->srv, c, wire, wire_body);
    femu_server_flush_conn(rt->srv, c);
  }
  femu_arena_destroy(&tmp);
}

static uint16_t rt_function_port(const femu_fn_runtime_t *rt, const femu_fn_def_t *def) {
  if (rt->is_python && rt->srv->services.profile.functions_isolation_function) {
    for (uint32_t i = 0; i < rt->registry.count; ++i)
      if (!strcmp(def->name, rt->registry.defs[i].name)) return rt->python_ports[i];
    return 0;
  }
  return rt->worker_http_port;
}

static const femu_fn_def_t *rt_find_http_def(const femu_fn_registry_t *reg, bool strict,
                                             femu_slice_t region,
                                             femu_slice_t function) {
  for (uint32_t i = 0U; i < reg->count; i++) {
    const femu_fn_def_t *d = &reg->defs[i];
    if (femu_fn_public_mode(d->kind, strict, d->invoker_restricted) != 0U &&
        femu_fn_rt_bytes_eq(region.ptr, region.len, (const uint8_t *)d->region, strlen(d->region)) && femu_fn_rt_bytes_eq(function.ptr, function.len, (const uint8_t *)d->name, strlen(d->name))) {
      return d;
    }
  }
  return NULL;
}

static femu_scheduler_overlap_t rt_scheduler_overlap(const femu_fn_runtime_t *rt);
static bool rt_schedule_rejects_overlap(femu_fn_runtime_t *rt, const femu_fn_def_t *def, femu_scheduler_overlap_t overlap);
static bool rt_enqueue_schedule_run(femu_fn_runtime_t *rt, const femu_fn_def_t *def,
                                    femu_fn_schedule_time_t schedule, femu_ps_error_t *refusal);

/* HTTPで呼べる関数をリージョン別にマニフェスト順で表示する。 */
static void rt_append_trigger_keys(const femu_fn_runtime_t *rt, fn_dynbuf_t *out, bool schedules) {
  const femu_fn_registry_t *reg = &rt->registry;
  bool first = true;
  for (uint32_t r = 0U; r < reg->count; r++) {
    const char *region = reg->defs[r].region;
    bool seen_before = false;
    for (uint32_t k = 0U; k < r && !seen_before; k++) {
      seen_before = (strcmp(reg->defs[k].region, region) == 0);
    }
    if (seen_before) continue;
    for (uint32_t i = r; i < reg->count; i++) {
      const femu_fn_def_t *d = &reg->defs[i];
      bool schedule = schedules && d->kind == FEMU_FN_TRIG_SCHEDULE;
      if ((!schedule && !femu_fn_rt_is_http(d->kind)) || strcmp(d->region, region) != 0) continue;
      if (!first) fn_db_puts(out, ", ");
      first = false;
      fn_db_puts(out, d->region);
      fn_db_puts(out, "-");
      fn_db_puts(out, d->name);
      if (schedule) fn_db_printf(out, "-%" PRIu64, rt->sources[rt->owner[i]].revision);
    }
  }
}

/* Answers a function that overran `timeoutSeconds` the way the official emulator does: a bare
 * `500` whose body is `{"code":"ECONNRESET"}` and which has no `Content-Type`
 * (`runtime.rs` `http_timeout_response`). Only the upstream connection is dropped: one worker
 * hosts the whole codebase, so stopping it would abort every other function's in-flight work. */
static void rt_timeout_http_proxy(femu_fn_runtime_t *rt, femu_fn_http_proxy_t *px, uint64_t now_v_ms) {
  rt_ui_history_http(rt, px, "timeout");
  static const char k_body[] = "{\"code\":\"ECONNRESET\"}";
  femu_conn_t *c = px->client_conn;
  bool ka = px->client_keep_alive;
  char msg[512];
  int mlen = snprintf(msg,
                      sizeof(msg),
                      "Your function \"%s\" timed out after ~%us. To configure this timeout, see\n"
                      "      https://firebase.google.com/docs/functions/manage-functions#set_timeout_and_memory_allocation.",
                      px->function_name,
                      (unsigned)(px->timeout_ms / 1000U));
  if (mlen > 0) {
    femu_fn_outbox_append_log(&rt->outbox, now_v_ms, "WARN", px->function_name, "", msg,
                              (size_t)femu_fn_rt_printed_len(mlen, sizeof(msg)));
  }
  if (px->streaming) {
    /* The head is out: the stream is cut off (reference `StreamCompletion::TimedOut`). */
    rt_drop_streamed_proxy(rt, px);
    return;
  }
  rt_proxy_close_slot(rt, px);
  if (c && c->active) {
    c->paused_fn_proxy = false;
    if (rt_strict(rt)) {
      /* Production's front end (reference `runtime.rs` `http_timeout_response`, strict). */
      static const char k_strict_body[] = "upstream request timeout";
      rt_send_http_text(rt, c, 504U, "Gateway Timeout", "text/plain", k_strict_body, sizeof(k_strict_body) - 1U, ka);
    } else {
      rt_send_http_text(rt, c, 500U, "Internal Server Error", NULL, k_body, sizeof(k_body) - 1U, ka);
    }
    femu_server_resume_conn(rt->srv, c);
  }
}

/* Whether a callable call asks for the stream: its first `Accept` field is exactly `text/event-stream` (reference
 * `http.rs` `accepts_callable_stream`; the SDK compares the same text). */
static bool rt_accepts_callable_stream(const femu_http1_req_t *req) {
  for (size_t i = 0U; i < req->header_count; i++) {
    if (femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("accept"))) {
      return femu_fn_rt_bytes_eq(req->headers[i].value.ptr, req->headers[i].value.len, RT_LIT("text/event-stream"));
    }
  }
  return false;
}

/* Whether `v` parses as a Rust `f64` (`str::parse`: an optional sign, then `inf`, `infinity`, `nan` in any case, or
 * decimal digits with an optional fraction and exponent) whose value is not above zero. Text that does not parse is
 * `false`, so it never refuses anything. */
static bool rt_q_not_positive(femu_slice_t v) {
  double q = 0.0;
  /* Rust's float grammar, an underflow read as zero; `nan` is never `<= 0`. */
  return femu_parse_f64(v.ptr, v.len, &q) && q <= 0.0;
}

/* Whether a caller of an HTTP function accepts an event stream (reference `http.rs` `accepts_event_stream`): some
 * `Accept` field renderable as text has a list member whose media type is `text/event-stream` and whose `q`, when it
 * parses as a number, is above zero. */
static bool rt_accepts_event_stream(const femu_http1_req_t *req) {
  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t value = req->headers[i].value;
    if (!femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("accept")) ||
        !femu_fn_rt_field_text(value.ptr, value.len)) continue;
    size_t start = 0U;
    while (start <= value.len) {
      size_t end = femu_fn_rt_find_byte(value.ptr, start, value.len, (uint8_t)',');
      size_t type_end, param;
      size_t type = femu_fn_rt_media_span(value.ptr, start, end, &type_end, &param);
      bool accepted = femu_fn_rt_ascii_ieq(value.ptr + type, type_end - type, RT_LIT("text/event-stream"));
      while (accepted && param < end) {
        size_t p_start = param + 1U;
        size_t next = femu_fn_rt_find_byte(value.ptr, p_start, end, (uint8_t)';');
        size_t eq = femu_fn_rt_find_byte(value.ptr, p_start, next, (uint8_t)'=');
        if (eq < next) {
          size_t name_end, text_end, cut;
          size_t name = femu_fn_rt_media_span(value.ptr, p_start, eq, &name_end, &cut);
          size_t text = femu_fn_rt_media_span(value.ptr, eq + 1U, next, &text_end, &cut);
          if (femu_fn_rt_ascii_ieq(value.ptr + name, name_end - name, RT_LIT("q")) &&
              rt_q_not_positive(femu_slice_from_bytes(value.ptr + text, text_end - text))) {
            accepted = false;
          }
        }
        param = next;
      }
      if (accepted) return true;
      start = end + 1U;
    }
  }
  return false;
}

/* The runtime's own refusal of a callable call (reference `http.rs` `callable_credential_refusal`, with the callable
 * CORS headers of `with_local_cors`): the JSON envelope under `status` (`application/json; charset=utf-8`, reference
 * `callable.rs`), or, on a streaming call, the SDK wrapper's one SSE record of it under the `200` it never replaces and
 * without a `Content-Type` (`streaming_callable_refusal`). */
static void rt_send_callable_refusal(femu_fn_runtime_t *rt,
                                     femu_conn_t *c,
                                     femu_slice_t origin,
                                     bool streaming,
                                     uint16_t status,
                                     const char *reason,
                                     const char *json_envelope,
                                     bool vary_always,
                                     bool keep_alive) {
  if (c == NULL || !c->active) return;
  bool valid_origin = femu_fn_rt_origin_ok(origin.ptr, origin.len);
  /* `Vary: Origin` goes with a reflected origin; `vary_always` sends it without one too (the wrapper's CORS middleware
   * answers every request, reference `strict_callable_credential_refusal`). */
  femu_http_header_t cors_fields[2];
  cors_fields[0].name = femu_slice_from_cstr("Access-Control-Allow-Origin");
  cors_fields[0].value = origin;
  cors_fields[1].name = femu_slice_from_cstr("Vary");
  cors_fields[1].value = femu_slice_from_cstr("Origin");
  const femu_http_header_t *cors = valid_origin ? cors_fields : (vary_always ? cors_fields + 1 : NULL);
  size_t cors_count = valid_origin ? 2U : (vary_always ? 1U : 0U);
  fn_dynbuf_t body;
  fn_db_init(&body, strlen(json_envelope) + 8U);
  if (streaming) fn_db_puts(&body, "data: ");
  fn_db_puts(&body, json_envelope);
  if (streaming) fn_db_puts(&body, "\n\n");
  femu_arena_t tmp;
  femu_slice_t wire;
  if (!body.oom && femu_arena_init(&tmp, body.len + origin.len + 512U)) {
    if (femu_http1_format_response_head(&tmp, streaming ? 200U : status, streaming ? "OK" : reason,
                                        streaming ? NULL : "application/json; charset=utf-8", cors, cors_count,
                                        body.len, keep_alive, &wire)) {
      if (!keep_alive) c->close_after_write = true;
      femu_slice_t wire_body = c->http1_is_head ? femu_slice_from_bytes(NULL, 0U)
                                                : femu_slice_from_bytes((const uint8_t *)body.buf, body.len);
      if (femu_server_queue_response(rt->srv, c, wire, wire_body) && c->active) femu_server_flush_conn(rt->srv, c);
    }
    femu_arena_destroy(&tmp);
  }
  fn_db_free(&body);
}

/* Use the socket peer even when the client supplies forwarding headers. */
static bool rt_peer_address(const femu_conn_t *c, char *out, size_t cap) {
  struct sockaddr_storage peer = {0};
  socklen_t len = (socklen_t)sizeof(peer);
  if (getpeername(c->fd, (struct sockaddr *)&peer, &len) != 0) return false;
  if (peer.ss_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in))
    return inet_ntop(AF_INET, &((struct sockaddr_in *)&peer)->sin_addr, out, (socklen_t)cap) != NULL;
  if (peer.ss_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6))
    return inet_ntop(AF_INET6, &((struct sockaddr_in6 *)&peer)->sin6_addr, out, (socklen_t)cap) != NULL;
  return false;
}

void femu_fn_runtime_handle_functions_port_http1(femu_fn_runtime_t *rt,
                                                 femu_conn_t *client_conn,
                                                 const femu_http1_req_t *req) {
  femu_fn_runtime_handle_rewrite(rt, client_conn, req, NULL, NULL);
}

void femu_fn_route_missing(femu_server_t *srv, femu_conn_t *c, const femu_http1_req_t *req,
                           const char *path, femu_fn_send_head_t send_head, const char *type,
                           const char *body, size_t len) {
  femu_arena_t tmp;
  femu_slice_t wire;
  if (!femu_arena_init(&tmp, len + 512U)) return;
  if (femu_http1_format_response(&tmp, 404U, "Not Found", type, NULL, 0U,
                                 femu_slice_from_bytes((const uint8_t *)body, len), req->keep_alive, &wire)) {
    bool head = femu_fn_rt_ascii_ieq(req->method.ptr, req->method.len, RT_LIT("HEAD"));
    if (!send_head) {
      (void)femu_server_send_conn_raw(srv, c, wire.ptr, head ? wire.len - len : wire.len, !req->keep_alive);
    } else if (send_head(srv, c, path, femu_fn_rt_ascii_ieq(req->method.ptr, req->method.len, RT_LIT("OPTIONS")), 404U,
                femu_slice_from_bytes(wire.ptr, wire.len - len))) {
      (void)femu_server_send_conn_raw(srv, c, (const uint8_t *)body, head ? 0 : len, !req->keep_alive);
    } else {
      (void)femu_server_send_conn_raw(srv, c, NULL, 0U, true);
    }
  } else {
    (void)femu_server_send_conn_raw(srv, c, NULL, 0U, true);
  }
  femu_arena_destroy(&tmp);
}

/* The entities femu_fn_rt_html_entity names. */
static const char *const k_html_entities[] = {"", "&amp;", "&lt;", "&gt;", "&quot;", "&#39;"};

static bool rt_http_recovering(femu_fn_runtime_t *rt) {
  if (femu_function_wait_recovery(rt->ever_discovered && rt->worker_pid > 0, rt->hello_received, rt->waiting_recovery)) {
    (void)rt_wait_for_hello(rt, 5000ULL, false, NULL, 0U);
  }
  return rt->recovering;
}

void femu_fn_runtime_handle_rewrite(femu_fn_runtime_t *rt, femu_conn_t *client_conn,
                                    const femu_http1_req_t *req, const char *path, femu_fn_send_head_t send_head) {
  bool ka = req->keep_alive;
  /* The `Origin` a reply echoes: every field joined with `, `, as Node hands them to the SDK's CORS middleware
   * (reference functions `http.rs` `function_origin`). Nothing is refused here; a set longer than the buffer (the
   * proxied reply keeps 256 bytes of it) is echoed as no origin. */
  uint8_t joined_origin[256];
  size_t joined_len = 0U;
  bool joined_fits = true;
  for (size_t i = 0U; i < req->header_count; i++) {
    if (!femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("origin"))) continue;
    femu_slice_t v = req->headers[i].value;
    size_t sep;
    joined_fits = femu_fn_rt_join_room(joined_fits, joined_len, v.len, sizeof(joined_origin), &sep);
    if (!joined_fits) continue;
    if (sep > 0U) memcpy(joined_origin + joined_len, ", ", 2U);
    if (v.len > 0U) memcpy(joined_origin + joined_len + sep, v.ptr, v.len);
    joined_len += sep + v.len;
  }
  femu_slice_t origin_val = femu_slice_from_bytes(joined_fits ? joined_origin : NULL, joined_fits ? joined_len : 0U);

  if (!rt || !rt->srv || rt_is_stopping(rt)) {
    if (rt && rt->srv) {
      femu_server_send_conn_json_cors(
          rt->srv,
          client_conn,
          503U,
          "Service Unavailable",
          origin_val,
          "{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"Functions runtime shutting down\"}}",
          false);
    }
    return;
  }
  if (rt_http_recovering(rt)) {
    femu_server_send_conn_json_cors(rt->srv, client_conn, 503U, "Service Unavailable", origin_val,
        "{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"Functions runner temporarily unavailable after a crash; waiting for restart\"}}", ka);
    return;
  }
  if (!rt->hello_received || rt->worker_http_port == 0U) {
    static const char missing[] = "{\"error\":{\"code\":404,\"status\":\"NOT_FOUND\",\"message\":\"no HTTP functions active\"}}";
    if (send_head) {
      femu_fn_route_missing(rt->srv, client_conn, req, path, send_head, "application/json", missing, sizeof(missing) - 1U);
    } else {
      femu_server_send_conn_json_cors(rt->srv, client_conn, 404U, "Not Found", origin_val, missing, ka);
    }
    return;
  }

  /* Resolve `/{project}/{region}/{name}[/{rest...}]`, or answer one of the two 404s of the official
   * emulator (`http.rs` `resolve_route`): a path that is not a function route gets the bare status
   * text, and a route whose function does not exist gets the sentence naming the key it looked for
   * and every key that exists. Neither carries CORS headers. The path is split RAW: nothing is
   * percent-decoded, so an escaped name is a different name. */
  femu_slice_t route_project = {0};
  femu_slice_t route_region = {0};
  femu_slice_t route_function = {0};
  const uint8_t *raw = req->path_raw.ptr;
  size_t a, b, c, d;
  bool routed = femu_fn_rt_route_split(raw, req->path_raw.len, &a, &b, &c, &d);
  if (routed) {
    route_project = femu_slice_from_bytes(raw + a, b - a);
    route_region = femu_slice_from_bytes(raw + b + 1U, c - b - 1U);
    route_function = femu_slice_from_bytes(raw + c + 1U, d - c - 1U);
  }
  if (!routed || !femu_fn_rt_bytes_eq(route_project.ptr, route_project.len, (const uint8_t *)rt->srv->project_id, strlen(rt->srv->project_id))) {
    femu_fn_route_missing(rt->srv, client_conn, req, path, send_head, "text/plain; charset=utf-8", "Not Found", 9U);
    return;
  }
  const femu_fn_def_t *def = rt_find_http_def(&rt->registry, rt_strict(rt), route_region, route_function);
  bool schedules = !rt->srv->services.profile.production_exact && femu_ps_port_service(rt->srv) == NULL;
  bool scheduled = false;
  if (!def) {
    for (uint32_t i = 0U; i < rt->registry.count; i++) {
      const femu_fn_def_t *candidate = &rt->registry.defs[i];
      if (candidate->kind != FEMU_FN_TRIG_SCHEDULE || !femu_slice_eq(route_region, femu_slice_from_cstr(candidate->region))) continue;
      char key[sizeof(candidate->name) + 21U];
      int n = snprintf(key, sizeof(key), "%s-%" PRIu64, candidate->name, rt->sources[rt->owner[i]].revision);
      bool indexed = femu_fn_rt_printed(n, sizeof(key)) && femu_slice_eq(route_function, femu_slice_from_cstr(key));
      if (schedules && indexed) {
        if (!femu_slice_eq(req->method, femu_slice_from_cstr("POST"))) {
          rt_send_http_text(rt, client_conn, 405U, "Method Not Allowed", "text/plain", "", 0U, ka);
          return;
        }
        def = candidate;
        break;
      }
      if (!schedules && (indexed || femu_slice_eq(route_function, femu_slice_from_cstr(candidate->name)))) scheduled = true;
    }
  }
  if (!def) {
    fn_dynbuf_t sentence;
    fn_db_init(&sentence, 256U);
    fn_db_puts(&sentence, "Function ");
    fn_db_append(&sentence, (const char *)route_region.ptr, route_region.len);
    fn_db_puts(&sentence, "-");
    fn_db_append(&sentence, (const char *)route_function.ptr, route_function.len);
    fn_db_puts(&sentence, scheduled
        ? " is a scheduled function. Trigger it when due via POST /v1/sessions/default/clock:runDue. The valid functions are: "
        : " does not exist, valid functions are: ");
    rt_append_trigger_keys(rt, &sentence, schedules);
    if (sentence.oom) {
      femu_server_send_conn_json(
          rt->srv, client_conn, 500U, "Internal Server Error", "{\"error\":\"OOM\"}", ka);
    } else {
      femu_fn_route_missing(rt->srv, client_conn, req, path, send_head, "text/html; charset=utf-8", sentence.buf, sentence.len);
    }
    fn_db_free(&sentence);
    return;
  }

  femu_arena_t arena;
  if (!femu_arena_init(&arena, 8192U)) {
    femu_server_send_conn_json_cors(
        rt->srv, client_conn, 500U, "Internal Server Error", origin_val, "{\"error\":\"OOM\"}", ka);
    return;
  }

  bool is_callable = (def->kind == FEMU_FN_TRIG_CALLABLE);
  bool is_preflight = femu_slice_eq(req->method, femu_slice_from_cstr("OPTIONS"));
  bool dispatch_task = false;
  if (femu_fn_public_mode(def->kind, rt_strict(rt), def->invoker_restricted) == 2U) {
    const char *ctl = rt->srv->control_token;
    size_t ctl_len = strlen(ctl);
    bool owner_ok = false;
    bool saw_auth = false;
    bool auth_ok = false;
    for (size_t i = 0U; i < req->header_count; i++) {
      if (femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("x-fireemu-owner-token"))) {
        femu_slice_t v = req->headers[i].value;
        if (ctl_len > 0U && v.len == ctl_len) {
          uint8_t diff = 0U;
          for (size_t j = 0U; j < ctl_len; j++) diff |= (uint8_t)(v.ptr[j] ^ (uint8_t)ctl[j]);
          if (diff == 0U) owner_ok = true;
        }
      } else if (femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("authorization"))) {
        saw_auth = true;
        femu_slice_t v = req->headers[i].value;
        if (v.len > 7U && femu_fn_rt_ascii_ieq(v.ptr, 7U, RT_LIT("Bearer "))) {
          const uint8_t *token = v.ptr + 7U;
          size_t d1, d2;
          if (femu_fn_rt_jwt_dots(token, v.len - 7U, &d1, &d2)) {
            femu_slice_t pay_b64 = {token + d1 + 1U, d2 - d1 - 1U};
            femu_slice_t pay_dec;
            femu_json_val_t claims;
            if (femu_base64url_decode(pay_b64, &arena, &pay_dec) == FEMU_CRYPTO_OK &&
                femu_json_parse(pay_dec, &arena, &claims) == FEMU_JSON_OK && claims.kind == FEMU_JSON_OBJECT) {
              const femu_json_val_t *iss = femu_json_object_get(&claims, femu_slice_from_cstr("iss"));
              if (iss && iss->kind == FEMU_JSON_STRING &&
                  (femu_slice_eq(iss->u.str_val, femu_slice_from_cstr("https://accounts.google.com")) ||
                   femu_slice_eq(iss->u.str_val, femu_slice_from_cstr("accounts.google.com")))) {
                auth_ok = true;
              }
            }
          }
        }
      }
    }
    uint32_t refused = femu_fn_rt_invoker_refusal(owner_ok, auth_ok, saw_auth);
    if (refused != 0U) {
      if (refused == 403U) {
        fn_dynbuf_t page;
        fn_db_init(&page, femu_fn_rt_allocation_hint(req->path_raw.len, 0U, 320U, SIZE_MAX));
        fn_db_puts(&page,
                   "<html><head>\n<meta http-equiv=\"content-type\" content=\"text/html;charset=utf-8\">\n"
                   "<title>403 Forbidden</title>\n</head>\n<body text=#000000 bgcolor=#ffffff>\n"
                   "<h1>Error: Forbidden</h1>\n<h2>Your client does not have permission to get URL <code>");
        for (size_t i = 0U; i < req->path_raw.len; i++) {
          uint8_t ch = req->path_raw.ptr[i];
          uint32_t entity = femu_fn_rt_html_entity(ch, false);
          if (entity != 0U) fn_db_puts(&page, k_html_entities[entity]);
          else fn_db_append(&page, (const char *)&ch, 1U);
        }
        fn_db_puts(&page, "</code> from this server.</h2>\n<h2></h2>\n</body></html>\n");
        femu_arena_destroy(&arena);
        if (!page.oom) {
          rt_send_http_text(rt, client_conn, 403U, "Forbidden", "text/html; charset=UTF-8", page.buf, page.len, ka);
        } else {
          femu_server_send_conn_json(rt->srv, client_conn, 500U, "Internal Server Error", "{\"error\":\"OOM\"}", ka);
        }
        fn_db_free(&page);
        return;
      }
      static const char k_invoker_unauth[] =
          "\n<html><head>\n<meta http-equiv=\"content-type\" content=\"text/html;charset=utf-8\">\n<title>401 "
          "Unauthorized</title>\n</head>\n<body text=#000000 bgcolor=#ffffff>\n<h1>Error: Unauthorized</h1>\n<h2>Your "
          "client does not have permission to the requested URL <code>/</code>.</h2>\n<h2></h2>\n</body></html>\n";
      femu_arena_destroy(&arena);
      rt_send_http_text(rt, client_conn, 401U, "Unauthorized", "text/html; charset=UTF-8", k_invoker_unauth,
                        sizeof(k_invoker_unauth) - 1U, ka);
      return;
    }
    dispatch_task = def->kind == FEMU_FN_TRIG_TASKS;
  }
  if (def->kind == FEMU_FN_TRIG_SCHEDULE) {
    femu_arena_destroy(&arena);
    femu_i128_t now = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
    bool ok = !rt_schedule_rejects_overlap(rt, def, rt_scheduler_overlap(rt)) &&
              rt_enqueue_schedule_run(rt, def, femu_fn_clock_manual(now), NULL);
    rt_send_http_text(rt, client_conn, ok ? 200U : 500U, ok ? "OK" : "Internal Server Error", "text/plain", "", 0U, ka);
    return;
  }
  /* Reference `http.rs` `respond`: a second-generation callable streams for exactly `Accept: text/event-stream`
   * (never its CORS preflight), a gen2 HTTP function also streams chunked replies regardless of Accept. */
  uint8_t stream_policy = RT_STREAM_NONE;
  uint32_t ask = femu_fn_rt_stream_ask(is_callable, is_preflight, def->generation);
  if (ask == 1U && rt_accepts_callable_stream(req)) {
    stream_policy = RT_STREAM_CALLABLE;
  } else if (ask == 2U) {
    static const uint8_t http_policy[] = {RT_STREAM_IF_CHUNKED, RT_STREAM_PROGRESSIVE_SSE};
    stream_policy = http_policy[(unsigned)rt_accepts_event_stream(req)];
  }
  femu_slice_t cors_origin = is_callable ? origin_val : femu_slice_from_bytes(NULL, 0U);
  femu_slice_t verified_auth_b64 = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t verified_auth_hdr = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t verified_appcheck_b64 = femu_slice_from_bytes(NULL, 0U);
  femu_slice_t verified_appcheck_hdr = femu_slice_from_bytes(NULL, 0U);

  bool appcheck_admitted = false;
  bool *consume_slot = NULL;
  const bool verify_http = !is_callable && rt_strict(rt) && !is_preflight;
  if ((is_callable && !is_preflight) || verify_http) {
    size_t auth_cnt = 0U;
    femu_slice_t auth_val = femu_slice_from_bytes(NULL, 0U);
    size_t appcheck_cnt = 0U;
    femu_slice_t appcheck_val = femu_slice_from_bytes(NULL, 0U);
    for (size_t i = 0U; i < req->header_count; i++) {
      if (femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("x-firebase-appcheck"))) {
        appcheck_cnt++;
        appcheck_val = req->headers[i].value;
      } else if (femu_fn_rt_ascii_ieq(req->headers[i].name.ptr, req->headers[i].name.len, RT_LIT("authorization"))) {
        auth_cnt++;
        auth_val = req->headers[i].value;
      }
    }

    /* `X-Firebase-AppCheck` goes through the one App Check verifier every product uses (RS256 with this process's
     * key, project, audience, virtual clock, registered and enabled app, current project epoch). Zero values,
     * several values, a folded or malformed value and any failed check all leave the request without an app. */
    {
      /* Only the count matters once there are several: two or more values are malformed. */
      femu_slice_t presented[2] = {appcheck_val, appcheck_val};
      femu_appcheck_decision_t acd;
      femu_appcheck_admit(rt->srv->services.appcheck, FEMU_APPCHECK_SVC_FUNCTIONS,
                          femu_slice_from_cstr(rt->srv->project_id), "http", femu_slice_from_cstr(def->name),
                          FEMU_APPCHECK_BYPASS_NONE, presented, appcheck_cnt > 2U ? 2U : appcheck_cnt, femu_vclock_sample(&rt->srv->clock, rt_mono_ns()),
                          &arena, &acd);
      if (acd.has_identity && !(is_callable && def->app_check_undetermined)) {
        fn_dynbuf_t app_json;
        fn_db_init(&app_json, femu_fn_rt_allocation_hint(acd.claims_json.len, acd.app_id.len, 64U, SIZE_MAX));
        fn_db_puts(&app_json, "{\"appId\":");
        fn_db_put_json_str(&app_json, (const char *)acd.app_id.ptr, acd.app_id.len);
        if (is_callable && def->consume_app_check_token) {
          consume_slot = acd.consumption;
          static const char *const replay[] = {",\"alreadyConsumed\":false", ",\"alreadyConsumed\":true"};
          fn_db_puts(&app_json, replay[consume_slot != NULL && *consume_slot]);
        }
        fn_db_puts(&app_json, ",\"token\":");
        fn_db_append(&app_json, (const char *)acd.claims_json.ptr, acd.claims_json.len);
        fn_db_puts(&app_json, "}");
        if (!app_json.oom &&
            femu_base64_std_encode(femu_slice_from_bytes((const uint8_t *)app_json.buf, app_json.len), &arena,
                                   &verified_appcheck_b64) == FEMU_CRYPTO_OK) {
          verified_appcheck_hdr = appcheck_val;
          appcheck_admitted = true;
        }
        fn_db_free(&app_json);
      }
    }

    /* `CallableTrust`: one `Bearer` value that is an ID token of an enabled account of this project, verified
     * against the account (`femu_auth_verify_callable_token`); `Bearer owner` and App Check tokens are not one. */
    if (auth_cnt == 1U && auth_val.len > 7U && femu_fn_rt_has_prefix(auth_val.ptr, auth_val.len, RT_LIT("Bearer "))) {
      femu_i128_t now_ns = femu_vclock_sample(&rt->srv->clock, rt_mono_ns());
      femu_slice_t raw_jwt = {auth_val.ptr + 7U, auth_val.len - 7U};
      femu_slice_t vuid = femu_slice_from_bytes(NULL, 0U);
      femu_json_val_t vclaims;
      bool verified = femu_auth_verify_callable_token(&rt->srv->services, femu_slice_from_cstr(rt->srv->project_id),
                                                      raw_jwt, now_ns, &arena, &vuid, &vclaims);
      if (verified && femu_json_object_get(&vclaims, femu_slice_from_cstr("fireemu_epoch")) == NULL) {
        femu_slice_t tok_json = femu_slice_from_cstr("{}");
        (void)femu_json_write(&vclaims, &arena, &tok_json);
        fn_dynbuf_t vjson;
        fn_db_init(&vjson, femu_fn_rt_allocation_hint(tok_json.len, vuid.len, 64U, SIZE_MAX));
        fn_db_puts(&vjson, "{\"uid\":");
        fn_db_put_json_str(&vjson, (const char *)vuid.ptr, vuid.len);
        fn_db_puts(&vjson, ",\"token\":");
        fn_db_append(&vjson, (const char *)tok_json.ptr, tok_json.len);
        fn_db_puts(&vjson, "}");
        if (!vjson.oom &&
            femu_base64_std_encode(
                femu_slice_from_bytes((const uint8_t *)vjson.buf, vjson.len),
                &arena,
                &verified_auth_b64) == FEMU_CRYPTO_OK) {
          verified_auth_hdr = auth_val;
        }
        fn_db_free(&vjson);
      }
    }

    static const char k_unauthenticated[] = "{\"error\":{\"message\":\"Unauthenticated\",\"status\":\"UNAUTHENTICATED\"}}";
    /* Strict ingress judges the credential before anything else (reference `http.rs` `respond` and
     * `strict_callable_credential`): no credential, or an empty one, goes on unauthenticated; the one Bearer ID token
     * of a user of this project verified above goes on as that user; any other single credential is the callable
     * wrapper's own `401 UNAUTHENTICATED` envelope (production's wrapper refuses it), and more than one
     * `Authorization` field is the front end's 401 page (the runner's HTTP server would keep only one of them). */
    uint32_t credential = femu_fn_rt_credential_verdict(is_callable && rt_strict(rt), auth_cnt, auth_val.len, verified_auth_b64.len > 0U);
    if (credential == 1U) {
      static const char k_unauthorized_page[] =
          "\n<html><head>\n<meta http-equiv=\"content-type\" content=\"text/html;charset=utf-8\">\n<title>401 "
          "Unauthorized</title>\n</head>\n<body text=#000000 bgcolor=#ffffff>\n<h1>Error: Unauthorized</h1>\n<h2>Your "
          "client does not have permission to the requested URL <code>/</code>.</h2>\n<h2></h2>\n</body></html>\n";
      femu_arena_destroy(&arena);
      rt_send_http_text(rt, client_conn, 401U, "Unauthorized", "text/html; charset=UTF-8", k_unauthorized_page,
                        sizeof(k_unauthorized_page) - 1U, ka);
      return;
    }
    if (credential == 2U) {
      femu_arena_destroy(&arena);
      rt_send_callable_refusal(rt, client_conn, cors_origin, stream_policy == RT_STREAM_CALLABLE, 401U, "Unauthorized",
                               k_unauthenticated, true, ka);
      return;
    }

    uint16_t refusal_status = (uint16_t)femu_fn_rt_app_check_refusal(appcheck_admitted, is_callable && def->enforce_app_check);
    if (refusal_status != 0U) {
      femu_arena_destroy(&arena);
      rt_send_callable_refusal(rt, client_conn, cors_origin, stream_policy == RT_STREAM_CALLABLE, refusal_status,
                               "Unauthorized", k_unauthenticated, false, ka);
      return;
    }
  }

  femu_fault_t fault = femu_fault_decide(&rt->srv->services, rt->srv->services.project_id,
                                        "functions.invoke", def->name, NULL);
  if (fault.http) {
    femu_arena_destroy(&arena);
    if (fault.drop) femu_server_close_conn(rt->srv, client_conn);
    else rt_send_http_text(rt, client_conn, fault.http, "Injected failure", "text/plain; charset=utf-8",
                           fault.message, strlen(fault.message), ka);
    if (fault.crash) rt_recover_after_worker_death(rt, "fault plan: crashRunner");
    return;
  }
  uint32_t occupied = rt_running_worker_count(rt->outbox.running_count, rt->active_http_count, rt->active_blocking_count, rt->late_event_count);
  if (femu_fn_rt_run_refusal(occupied, rt->srv->functions_max_running) != 0U) {
    if (femu_fn_rt_concurrency_hint(occupied, rt->srv->functions_max_running, rt->warned_concurrency,
                                    rt->srv->services.functions_console_active)) {
      rt->warned_concurrency = true;
      fprintf(stderr, kConcurrencyHint, rt->srv->functions_max_running);
    }
    char message[256];
    (void)snprintf(message, sizeof(message), "function %s is at its concurrency limit; retry later", def->name);
    femu_arena_destroy(&arena);
    rt_send_http_text(rt, client_conn, 502U, "Bad Gateway", "text/plain; charset=utf-8",
                      message, strlen(message), ka);
    return;
  }

  femu_fn_http_proxy_t *px = NULL;
  for (size_t i = 0U; i < rt->proxy_count; i++) {
    if (!rt->proxies[i]->active) {
      px = rt->proxies[i];
      break;
    }
  }
  /* The reactor retains each slot address as user_data, so only move the pointer array. */
  if (!px && rt->proxy_count == rt->proxy_capacity && rt->proxy_capacity < FEMU_FN_MAX_HTTP_PROXIES) {
    size_t capacity = femu_capacity_next(rt->proxy_capacity, FEMU_FN_MAX_HTTP_PROXIES);
    femu_fn_http_proxy_t **grown = realloc(rt->proxies, capacity * sizeof(*grown));
    if (grown) {
      rt->proxies = grown;
      rt->proxy_capacity = capacity;
    }
  }
  if (!px && rt->proxy_count < rt->proxy_capacity) {
    px = calloc(1U, sizeof(*px));
    if (px) {
      px->fd = -1;
      rt->proxies[rt->proxy_count++] = px;
    }
  }
  if (!px) {
    femu_arena_destroy(&arena);
    femu_server_send_conn_json_cors(
        rt->srv, client_conn, 503U, "Service Unavailable", cors_origin, "{\"error\":\"proxy slots full\"}", ka);
    return;
  }

  int ufd = socket(AF_INET, SOCK_STREAM, 0);
  if (ufd < 0 || !femu_set_nonblocking_cloexec(ufd)) {
    if (ufd >= 0) close(ufd);
    femu_arena_destroy(&arena);
    femu_server_send_conn_json_cors(
        rt->srv, client_conn, 502U, "Bad Gateway", cors_origin, "{\"error\":\"socket failed\"}", ka);
    return;
  }

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(rt_function_port(rt, def));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int cr = connect(ufd, (struct sockaddr *)&addr, sizeof(addr));
  if (cr < 0 && errno != EINPROGRESS) {
    close(ufd);
    femu_arena_destroy(&arena);
    femu_server_send_conn_json_cors(
        rt->srv, client_conn, 502U, "Bad Gateway", cors_origin, "{\"error\":\"connect failed\"}", ka);
    return;
  }

  /* Serialize sanitized HTTP/1.1 upstream request with `Connection: close` and `X-Fireemu-Runner-Secret`. */
  fn_dynbuf_t ureq;
  fn_db_init(&ureq, femu_fn_rt_allocation_hint(req->body.len, 0U, 1024U, SIZE_MAX));
  fn_db_append(&ureq, (const char *)req->method.ptr, req->method.len);
  fn_db_puts(&ureq, " ");
  fn_db_append(&ureq, (const char *)req->target.ptr, req->target.len);
  fn_db_puts(&ureq, " HTTP/1.1\r\n");
  char fallback[32];
  snprintf(fallback, sizeof fallback, "127.0.0.1:%u", (unsigned)rt->srv->bound_functions_port);
  femu_slice_t authority = femu_slice_from_cstr(fallback);
  (void)femu_http1_get_header(req, "host", &authority);
  fn_db_puts(&ureq, "Host: ");
  fn_db_append(&ureq, (const char *)authority.ptr, authority.len);
  fn_db_puts(&ureq, "\r\n");
  fn_db_printf(&ureq, "X-Fireemu-Runner-Secret: %s\r\n", rt->runner_secret);
  fn_db_puts(&ureq, "Connection: close\r\n");
  static const char *const dispatch_headers[] = {"", "X-Fireemu-Task-Dispatch: 1\r\n"};
  fn_db_puts(&ureq, dispatch_headers[dispatch_task]);
  /* Runners distinguish an absent body from an explicitly empty body. */
  if (req->body.len > 0U || femu_http1_get_header(req, "content-length", NULL) ||
      femu_http1_get_header(req, "transfer-encoding", NULL)) {
    fn_db_printf(&ureq, "Content-Length: %zu\r\n", req->body.len);
  }
  const bool strict = rt_strict(rt);

  for (size_t i = 0U; i < req->header_count; i++) {
    femu_slice_t hn = req->headers[i].name;
    femu_slice_t hv = req->headers[i].value;
    if (femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("host")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("connection")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("content-length")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("transfer-encoding")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("expect")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-runner-secret")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-blocking-request-id")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-task-dispatch")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-task-identity")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-invocation-id")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-credential-verified")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-appcheck-verified")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-verified-auth")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-verified-appcheck")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-owner-token")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-fireemu-ui-storage-patch")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-callable-context-auth")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-original-auth"))) {
      continue;
    }
    if (is_callable && (femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("authorization")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-firebase-appcheck")))) {
      continue;
    }
    if (strict && (femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-forwarded-for")) ||
        femu_fn_rt_ascii_ieq(hn.ptr, hn.len, RT_LIT("x-forwarded-proto")))) {
      continue;
    }
    fn_db_append(&ureq, (const char *)hn.ptr, hn.len);
    fn_db_puts(&ureq, ": ");
    fn_db_append(&ureq, (const char *)hv.ptr, hv.len);
    fn_db_puts(&ureq, "\r\n");
  }
  if (strict) {
    /* Where the request came from, as production's front end sets it (reference `http.rs`
     * `add_strict_forwarding_headers`); the caller's own fields were dropped above. */
    char peer[INET6_ADDRSTRLEN];
    if (rt_peer_address(client_conn, peer, sizeof(peer))) fn_db_printf(&ureq, "X-Forwarded-For: %s\r\n", peer);
    /* Cloud Run / Firebase Functions production always serves HTTPS, so strict sends X-Forwarded-Proto: https. */
    static const char *const proto[] = {"X-Forwarded-Proto: http\r\n", "X-Forwarded-Proto: https\r\n"};
    fn_db_puts(&ureq, proto[(unsigned)femu_fn_rt_forward_https(true)]);
  }
  const bool python_target = rt->is_python || rt->sources[rt->owner[def - rt->registry.defs]].python;
  const bool custom_runner = rt->runner_argc != 0U;
  static const char *const auth_marker[] = {"", "X-Fireemu-Credential-Verified: 1\r\n"};
  static const char *const app_marker[] = {"", "X-Fireemu-AppCheck-Verified: 1\r\n"};
  fn_db_puts(&ureq, auth_marker[femu_fn_worker_marker(verify_http, rt->srv->services.profile.id_token_signing_session_rsa &&
                                                                  verified_auth_b64.len > 0U, python_target, custom_runner)]);
  fn_db_puts(&ureq, app_marker[femu_fn_worker_marker(verify_http, appcheck_admitted, python_target, custom_runner)]);
  if (is_callable && verified_auth_b64.len > 0U) {
    fn_db_puts(&ureq, "Authorization: ");
    fn_db_append(&ureq, (const char *)verified_auth_hdr.ptr, verified_auth_hdr.len);
    fn_db_puts(&ureq, "\r\nX-Fireemu-Verified-Auth: ");
    fn_db_append(&ureq, (const char *)verified_auth_b64.ptr, verified_auth_b64.len);
    fn_db_puts(&ureq, "\r\n");
  }
  const bool forward_appcheck = is_callable && verified_appcheck_b64.len > 0U && (!rt->is_python || rt->python_local_jwks);
  if (forward_appcheck) {
    fn_db_puts(&ureq, "X-Firebase-AppCheck: ");
    fn_db_append(&ureq, (const char *)verified_appcheck_hdr.ptr, verified_appcheck_hdr.len);
    fn_db_puts(&ureq, "\r\nX-Fireemu-Verified-AppCheck: ");
    fn_db_append(&ureq, (const char *)verified_appcheck_b64.ptr, verified_appcheck_b64.len);
    fn_db_puts(&ureq, "\r\n");
  }
  fn_db_puts(&ureq, "\r\n");
  fn_db_append(&ureq, (const char *)req->body.ptr, req->body.len);
  bool req_is_head = femu_slice_eq(req->method, femu_slice_from_cstr("HEAD"));
  char saved_orig[256];
  size_t saved_orig_len = 0U;
  if (cors_origin.len > 0U && cors_origin.len <= sizeof(saved_orig)) {
    memcpy(saved_orig, cors_origin.ptr, cors_origin.len);
    saved_orig_len = cors_origin.len;
  }
  femu_arena_destroy(&arena);

  if (ureq.oom) {
    fn_db_free(&ureq);
    close(ufd);
    femu_server_send_conn_json_cors(
        rt->srv,
        client_conn,
        500U,
        "Internal Server Error",
        femu_slice_from_bytes((const uint8_t *)saved_orig, saved_orig_len),
        "{\"error\":\"OOM\"}",
        ka);
    return;
  }

  memset(px, 0, sizeof(*px));
  px->active = true;
  px->fd = ufd;
  px->client_conn = client_conn;
  px->client_keep_alive = ka;
  px->req_is_head = req_is_head;
  if (saved_orig_len > 0U) {
    memcpy(px->client_origin, saved_orig, saved_orig_len);
    px->client_origin_len = saved_orig_len;
  }
  snprintf(px->function_name, sizeof(px->function_name), "%s", def->name);
  px->timeout_ms = def->timeout_ms;
  px->stream_policy = stream_policy;
  px->deadline_mono_ms = rt_mono_ms() + (uint64_t)def->timeout_ms;
  px->req_buf = (uint8_t *)ureq.buf;
  px->req_len = ureq.len;
  px->req_pos = 0U;

  px->send_head = send_head;
  px->rewrite_options = is_preflight;
  if (send_head) px->rewrite_path = strdup(path);
  if ((send_head && !px->rewrite_path) ||
      !femu_event_loop_add(&rt->srv->loop, ufd, FEMU_EV_READ | FEMU_EV_WRITE, px)) {
    free(px->rewrite_path);
    free(px->req_buf);
    memset(px, 0, sizeof(*px));
    px->fd = -1;
    close(ufd);
    femu_server_send_conn_json_cors(
        rt->srv,
        client_conn,
        502U,
        "Bad Gateway",
        femu_slice_from_bytes((const uint8_t *)saved_orig, saved_orig_len),
        "{\"error\":\"event loop full\"}",
        ka);
    return;
  }

  /* The proxy is registered and can now forward the request. */
  if (forward_appcheck && appcheck_admitted && consume_slot != NULL) (void)femu_authcfg_ac_consume(consume_slot);
  px->history_event = rt_ui_next_event(rt);
  size_t method_length = femu_fn_rt_clip(req->method.len, sizeof(px->history_method) - 1U);
  if (method_length != 0U) memcpy(px->history_method, req->method.ptr, method_length);
  rt_python_acquire(rt, &px->lease);
  px->has_secrets = def->has_secrets;
  rt->active_secret_calls += px->has_secrets;
  rt->active_http_count++;
  client_conn->paused_fn_proxy = true;
  femu_server_sync_conn_events(rt->srv, client_conn);
}

/* --- Synchronous Blocking Auth Bridge (with Non-Blocking Re-Entrant Reactor Pump!) --- */


static bool rt_live_blocking(femu_fn_runtime_t *rt, uint8_t event, const femu_fn_def_t **def,
                             uint8_t *mask, bool *has_api, char *err, size_t cap) {
  const femu_services_t *svc = &rt->srv->services;
  const femu_profile_t *p = &svc->profile;
  if (has_api) *has_api = false;
  *mask = 0U;
  *def = NULL;
  femu_arena_t arena;
  if (!femu_arena_init(&arena, 4096U)) {
    if (err && cap) snprintf(err, cap, "auth.blockingFunctions: out of memory");
    return false;
  }
  femu_auth_blocking_config_t api;
  if (!femu_auth_blocking_config(svc, event, &arena, &api)) {
    femu_arena_destroy(&arena);
    if (err && cap) snprintf(err, cap, "auth.blockingFunctions: failed to read Admin API configuration");
    return false;
  }
  bool ok = true;
  if (api.name.len) {
    if (has_api) *has_api = true;
    for (uint32_t i = 0; i < rt->registry.count; ++i) {
      const femu_fn_def_t *d = &rt->registry.defs[i];
      if (femu_auth_api_target(d->kind == FEMU_FN_TRIG_AUTH_BLOCKING, d->blocking_event == event,
                               femu_slice_eq(api.region, femu_slice_from_cstr(d->region)),
                               femu_slice_eq(api.name, femu_slice_from_cstr(d->name)))) {
        *def = d;
        break;
      }
    }
    uint64_t hash = femu_key_index_hash(0xcbf29ce484222325ULL, api.region.ptr, api.region.len);
    hash = femu_key_index_hash(hash, (const uint8_t *)"/", 1U);
    hash = femu_key_index_hash(hash, api.name.ptr, api.name.len);
    if (!hash) hash = 1U;
    if (!*def && rt->ever_discovered && rt->warned_missing_blocking[event] != hash) {
      rt->warned_missing_blocking[event] = hash;
      fprintf(stderr, "warning: auth.blockingFunctions: no local blocking handler for functionUri %.*s/%.*s\n",
              (int)femu_fn_rt_clip(api.region.len, 60U), (const char *)api.region.ptr,
              (int)femu_fn_rt_clip(api.name.len, 120U), (const char *)api.name.ptr);
    }
  } else {
    ok = rt_resolve_blocking_def(&rt->registry, p, (femu_fn_blocking_event_t)event, def, err, cap);
  }
  if (ok && (*def || !api.name.len)) rt->warned_missing_blocking[event] = 0U;
  femu_arena_destroy(&arena);
  if (!ok || !*def) return ok;
  const femu_fn_def_t *d = *def;
  bool global = p->auth_forward_inbound_credentials, restrict_tokens = p->auth_blocking_forward_present;
  if (femu_auth_api_token(api.forward_present, api.id_token, d->blocking_id_token,
                          femu_auth_blocking_token_allowed(global, d->blocking_id_token, restrict_tokens,
                                                           p->auth_blocking_forward_id_token))) *mask |= 1U;
  if (femu_auth_api_token(api.forward_present, api.access_token, d->blocking_access_token,
                          femu_auth_blocking_token_allowed(global, d->blocking_access_token, restrict_tokens,
                                                           p->auth_blocking_forward_access_token))) *mask |= 2U;
  if (femu_auth_api_token(api.forward_present, api.refresh_token, d->blocking_refresh_token,
                          femu_auth_blocking_token_allowed(global, d->blocking_refresh_token, restrict_tokens,
                                                           p->auth_blocking_forward_refresh_token))) *mask |= 4U;
  return true;
}

static bool rt_append_filtered_blocking_context(fn_dynbuf_t *body, femu_slice_t event_context_json, uint8_t mask) {
  if (event_context_json.len == 0U) {
    fn_db_puts(body, "{}");
    return !body->oom;
  }
  femu_arena_t arena;
  if (!femu_arena_init(&arena, event_context_json.len + 1024U)) {
    return false;
  }
  femu_json_val_t ctx;
  if (femu_json_parse(event_context_json, &arena, &ctx) != FEMU_JSON_OK || ctx.kind != FEMU_JSON_OBJECT) {
    femu_arena_destroy(&arena);
    return false;
  }
  const femu_json_val_t *cred = femu_json_object_get(&ctx, femu_slice_from_cstr("credential"));
  if (!cred || cred->kind != FEMU_JSON_OBJECT) {
    femu_arena_destroy(&arena);
    fn_db_append(body, (const char *)event_context_json.ptr, event_context_json.len);
    return !body->oom;
  }
  bool allow_id = femu_auth_token_selected(mask, 1U);
  bool allow_acc = femu_auth_token_selected(mask, 2U);
  bool allow_ref = femu_auth_token_selected(mask, 4U);
  const femu_json_val_t *ev_type = femu_json_object_get(&ctx, femu_slice_from_cstr("eventType"));
  const femu_json_val_t *prov = femu_json_object_get(cred, femu_slice_from_cstr("providerId"));
  const femu_json_val_t *jid = allow_id ? femu_json_object_get(cred, femu_slice_from_cstr("idToken")) : NULL;
  const femu_json_val_t *jacc = allow_acc ? femu_json_object_get(cred, femu_slice_from_cstr("accessToken")) : NULL;
  const femu_json_val_t *jref = allow_ref ? femu_json_object_get(cred, femu_slice_from_cstr("refreshToken")) : NULL;
  fn_db_puts(body, "{");
  bool first = true;
  if (ev_type && ev_type->kind == FEMU_JSON_STRING) {
    fn_db_puts(body, "\"eventType\":");
    fn_db_put_json_str(body, (const char *)ev_type->u.str_val.ptr, ev_type->u.str_val.len);
    first = false;
  }
  const femu_json_val_t *method = femu_json_object_get(&ctx, femu_slice_from_cstr("signInMethod"));
  if (method && method->kind == FEMU_JSON_STRING) {
    if (!first) fn_db_puts(body, ",");
    fn_db_puts(body, "\"signInMethod\":");
    fn_db_put_json_str(body, (const char *)method->u.str_val.ptr, method->u.str_val.len);
    first = false;
  }
  const femu_json_val_t *profile = femu_json_object_get(&ctx, femu_slice_from_cstr("rawUserInfo"));
  if (profile && profile->kind == FEMU_JSON_STRING) {
    if (!first) fn_db_puts(body, ",");
    fn_db_puts(body, "\"rawUserInfo\":");
    fn_db_put_json_str(body, (const char *)profile->u.str_val.ptr, profile->u.str_val.len);
    first = false;
  }
  if ((jid && jid->kind == FEMU_JSON_STRING) || (jacc && jacc->kind == FEMU_JSON_STRING) ||
      (jref && jref->kind == FEMU_JSON_STRING)) {
    if (!first) fn_db_puts(body, ",");
    fn_db_puts(body, "\"credential\":{");
    bool cfirst = true;
    if (prov && prov->kind == FEMU_JSON_STRING) {
      fn_db_puts(body, "\"providerId\":");
      fn_db_put_json_str(body, (const char *)prov->u.str_val.ptr, prov->u.str_val.len);
      cfirst = false;
    }
    if (jid && jid->kind == FEMU_JSON_STRING) {
      if (!cfirst) fn_db_puts(body, ",");
      fn_db_puts(body, "\"idToken\":");
      fn_db_put_json_str(body, (const char *)jid->u.str_val.ptr, jid->u.str_val.len);
      cfirst = false;
    }
    if (jacc && jacc->kind == FEMU_JSON_STRING) {
      if (!cfirst) fn_db_puts(body, ",");
      fn_db_puts(body, "\"accessToken\":");
      fn_db_put_json_str(body, (const char *)jacc->u.str_val.ptr, jacc->u.str_val.len);
      cfirst = false;
    }
    if (jref && jref->kind == FEMU_JSON_STRING) {
      if (!cfirst) fn_db_puts(body, ",");
      fn_db_puts(body, "\"refreshToken\":");
      fn_db_put_json_str(body, (const char *)jref->u.str_val.ptr, jref->u.str_val.len);
    }
    fn_db_puts(body, "}");
  }
  fn_db_puts(body, "}");
  femu_arena_destroy(&arena);
  return !body->oom;
}

static uint8_t rt_cb_auth_blocking_policy(void *ctx, uint8_t blocking_kind, const char **region, const char **name) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  const femu_fn_def_t *def;
  uint8_t mask;
  if (!rt || rt_is_stopping(rt) || !rt_live_blocking(rt, blocking_kind, &def, &mask, NULL, NULL, 0U) || !def) return 0U;
  if (region) *region = def->region;
  if (name) *name = def->name;
  return mask;
}

static void rt_append_json_str_member(fn_dynbuf_t *b, const char *key, const femu_json_val_t *v, bool *first) {
  if (v == NULL || v->kind != FEMU_JSON_STRING) return;
  if (!*first) fn_db_puts(b, ",");
  *first = false;
  fn_db_put_json_str(b, key, strlen(key));
  fn_db_puts(b, ":");
  fn_db_put_json_str(b, (const char *)v->u.str_val.ptr, v->u.str_val.len);
}

static void rt_append_prod_blocking_user_record(fn_dynbuf_t *b, const femu_json_val_t *uval) {
  fn_db_puts(b, "{");
  bool first = true;
  rt_append_json_str_member(b, "uid", femu_json_object_get(uval, femu_slice_from_cstr("uid")), &first);
  const femu_json_val_t *email = femu_json_object_get(uval, femu_slice_from_cstr("email"));
  if (email != NULL && email->kind == FEMU_JSON_STRING) {
    rt_append_json_str_member(b, "email", email, &first);
    const femu_json_val_t *ev = femu_json_object_get(uval, femu_slice_from_cstr("emailVerified"));
    if (!first) fn_db_puts(b, ",");
    first = false;
    fn_db_puts(b, "\"email_verified\":");
    fn_db_puts(b, (ev != NULL && ev->kind == FEMU_JSON_BOOL && ev->u.bool_val) ? "true" : "false");
  }
  rt_append_json_str_member(b, "display_name", femu_json_object_get(uval, femu_slice_from_cstr("displayName")), &first);
  rt_append_json_str_member(b, "photo_url", femu_json_object_get(uval, femu_slice_from_cstr("photoURL")), &first);
  rt_append_json_str_member(b, "phone_number", femu_json_object_get(uval, femu_slice_from_cstr("phoneNumber")), &first);
  const femu_json_val_t *dis = femu_json_object_get(uval, femu_slice_from_cstr("disabled"));
  if (dis != NULL && dis->kind == FEMU_JSON_BOOL && dis->u.bool_val) {
    if (!first) fn_db_puts(b, ",");
    first = false;
    fn_db_puts(b, "\"disabled\":true");
  }
  const femu_json_val_t *cc = femu_json_object_get(uval, femu_slice_from_cstr("customClaims"));
  if (cc != NULL && cc->kind == FEMU_JSON_OBJECT && cc->u.object_val.count > 0U) {
    femu_arena_t ca;
    if (femu_arena_init(&ca, 1024U)) {
      femu_slice_t cc_raw;
      if (femu_json_write(cc, &ca, &cc_raw) == FEMU_JSON_OK) {
        if (!first) fn_db_puts(b, ",");
        first = false;
        fn_db_puts(b, "\"custom_claims\":");
        fn_db_append(b, (const char *)cc_raw.ptr, cc_raw.len);
      }
      femu_arena_destroy(&ca);
    }
  }
  rt_append_json_str_member(b, "tenant_id", femu_json_object_get(uval, femu_slice_from_cstr("tenantId")), &first);
  const femu_json_val_t *ef = femu_json_object_get(uval, femu_slice_from_cstr("mfaInfo"));
  if (ef != NULL && ef->kind == FEMU_JSON_ARRAY && ef->u.array_val.count > 0U) {
    if (!first) fn_db_puts(b, ",");
    first = false;
    fn_db_puts(b, "\"multi_factor\":{\"enrolled_factors\":[");
    size_t factors = 0U;
    for (size_t i = 0U; i < ef->u.array_val.count; i++) {
      const femu_json_val_t *fe = &ef->u.array_val.items[i];
      if (!femu_fn_rt_kind_is((uint32_t)fe->kind, FEMU_JSON_OBJECT)) continue;
      if (factors++ != 0U) fn_db_puts(b, ",");
      fn_db_puts(b, "{");
      bool ff = true;
      const femu_json_val_t *phone = femu_json_object_get(fe, femu_slice_from_cstr("phoneInfo"));
      rt_append_json_str_member(b, "uid", femu_json_object_get(fe, femu_slice_from_cstr("mfaEnrollmentId")), &ff);
      if (!ff) fn_db_puts(b, ",");
      fn_db_puts(b, phone ? "\"factor_id\":\"phone\"" : "\"factor_id\":\"totp\"");
      ff = false;
      rt_append_json_str_member(b, "display_name", femu_json_object_get(fe, femu_slice_from_cstr("displayName")), &ff);
      rt_append_json_str_member(b, "enrollment_time", femu_json_object_get(fe, femu_slice_from_cstr("enrolledAt")), &ff);
      rt_append_json_str_member(b, "phone_number", phone, &ff);
      fn_db_puts(b, "}");
    }
    fn_db_puts(b, "]}");
  }
  const femu_json_val_t *pds = femu_json_object_get(uval, femu_slice_from_cstr("providerData"));
  if (!first) fn_db_puts(b, ",");
  first = false;
  fn_db_puts(b, "\"provider_data\":[");
  if (pds != NULL && pds->kind == FEMU_JSON_ARRAY) {
    size_t providers = 0U;
    for (size_t i = 0U; i < pds->u.array_val.count; i++) {
      const femu_json_val_t *pe = &pds->u.array_val.items[i];
      if (!femu_fn_rt_kind_is((uint32_t)pe->kind, FEMU_JSON_OBJECT)) continue;
      if (providers++ != 0U) fn_db_puts(b, ",");
      fn_db_puts(b, "{");
      bool pf = true;
      rt_append_json_str_member(b, "provider_id", femu_json_object_get(pe, femu_slice_from_cstr("providerId")), &pf);
      rt_append_json_str_member(b, "uid", femu_json_object_get(pe, femu_slice_from_cstr("uid")), &pf);
      rt_append_json_str_member(b, "display_name", femu_json_object_get(pe, femu_slice_from_cstr("displayName")), &pf);
      rt_append_json_str_member(b, "email", femu_json_object_get(pe, femu_slice_from_cstr("email")), &pf);
      rt_append_json_str_member(b, "photo_url", femu_json_object_get(pe, femu_slice_from_cstr("photoURL")), &pf);
      rt_append_json_str_member(b, "phone_number", femu_json_object_get(pe, femu_slice_from_cstr("phoneNumber")), &pf);
      fn_db_puts(b, "}");
    }
  }
  fn_db_puts(b, "]");
  const femu_json_val_t *meta = femu_json_object_get(uval, femu_slice_from_cstr("metadata"));
  if (meta != NULL && meta->kind == FEMU_JSON_OBJECT) {
    fn_db_puts(b, ",\"metadata\":{");
    const femu_json_val_t *created = femu_json_object_get(meta, femu_slice_from_cstr("creationTime"));
    const femu_json_val_t *last = femu_json_object_get(meta, femu_slice_from_cstr("lastSignInTime"));
    /* Emulator records use RFC 3339, while the SDK's JWT metadata uses epoch milliseconds. */
    femu_i128_t instant;
    if (created && created->kind == FEMU_JSON_INT64) {
      fn_db_printf(b, "\"creation_time\":%" PRId64, created->u.int64_val);
      if (last && last->kind == FEMU_JSON_INT64)
        fn_db_printf(b, ",\"last_sign_in_time\":%" PRId64, last->u.int64_val);
    } else if (created && created->kind == FEMU_JSON_STRING &&
               femu_parse_rfc3339(created->u.str_val, &instant, NULL) == FEMU_CLOCK_OK) {
      fn_db_printf(b, "\"creation_time\":%" PRId64, rt_i128_to_epoch_ms(instant));
      if (last && last->kind == FEMU_JSON_STRING && femu_parse_rfc3339(last->u.str_val, &instant, NULL) == FEMU_CLOCK_OK)
        fn_db_printf(b, ",\"last_sign_in_time\":%" PRId64, rt_i128_to_epoch_ms(instant));
    }
    fn_db_puts(b, "}");
  }
  fn_db_puts(b, "}");
}

static bool rt_cb_auth_blocking(void *ctx,
                                uint8_t blocking_kind,
                                femu_slice_t user_record_json,
                                femu_slice_t event_context_json,
                                uint16_t *out_http_status,
                                char *out_err_status,
                                size_t err_status_cap,
                                char *out_err_msg,
                                size_t err_msg_cap,
                                char *out_overrides_json,
                                size_t overrides_cap) {
  femu_fn_runtime_t *rt = (femu_fn_runtime_t *)ctx;
  if (out_http_status) *out_http_status = 200U;
  if (out_err_status && err_status_cap > 0U) out_err_status[0] = '\0';
  if (out_err_msg && err_msg_cap > 0U) out_err_msg[0] = '\0';
  if (out_overrides_json && overrides_cap >= 3U) {
    out_overrides_json[0] = '{';
    out_overrides_json[1] = '}';
    out_overrides_json[2] = '\0';
  } else if (out_overrides_json && overrides_cap > 0U) {
    out_overrides_json[0] = '\0';
  }

  if (!rt) {
    return blocking_kind != FEMU_FN_BLOCK_BEFORE_SEND_SMS;
  }
  if (rt_is_stopping(rt)) {
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Functions runtime shutting down");
    return false;
  }
  const femu_fn_def_t *def = NULL;
  char sel_err[256] = {0};
  uint8_t token_mask;
  bool has_api;
  bool sel_ok = rt_live_blocking(rt, blocking_kind, &def, &token_mask, &has_api, sel_err, sizeof(sel_err));
  uint32_t ready = femu_fn_rt_blocking_ready(rt->ever_discovered, rt->hello_received, rt->worker_http_port, sel_ok, def != NULL);
  if (ready == 4U) {
    if (rt->active_blocking_count >= 32U) {
      if (out_http_status) *out_http_status = FEMU_SVC_AUTH_BLOCKING_CAPACITY;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function worker recovery at concurrency limit; retry later");
      return false;
    }
    if (!rt_is_stopping(rt)) {
      char serr[256] = {0};
      if (rt->worker_pid <= 0 && !rt->restart_paused) {
        rt->startup_failed = false;
        rt->startup_err[0] = '\0';
        (void)rt_spawn_worker(rt, serr, sizeof(serr));
      }
      if (rt->worker_pid > 0) {
        rt->active_blocking_count++;
        (void)rt_wait_for_hello(rt, 5000ULL, false, serr, sizeof(serr));
        rt->active_blocking_count--;
      }
    }
    sel_err[0] = '\0';
    sel_ok = rt_live_blocking(rt, blocking_kind, &def, &token_mask, &has_api, sel_err, sizeof(sel_err));
    ready = femu_fn_rt_blocking_woken(rt_is_stopping(rt), rt->ever_discovered, rt->hello_received, rt->worker_http_port, sel_ok,
                                      def != NULL);
    if (ready == 3U) {
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function worker unavailable");
      return false;
    }
  }
  uint16_t selection_error = femu_auth_selection_error(blocking_kind, ready, has_api);
  if (selection_error) {
    if (out_http_status) *out_http_status = selection_error;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "%s", sel_err[0] ? sel_err : "Blocking function selection invalid or handler missing");
    return false;
  }
  if (ready == 1U) return true;
  uint32_t occupied = rt_running_worker_count(rt->outbox.running_count, rt->active_http_count, rt->active_blocking_count, rt->late_event_count);
  if (femu_fn_rt_blocking_refusal(occupied, rt->srv->functions_max_running, rt->active_blocking_count) != 0U) {
    if (femu_fn_rt_concurrency_hint(occupied, rt->srv->functions_max_running, rt->warned_concurrency,
                                    rt->srv->services.functions_console_active)) {
      rt->warned_concurrency = true;
      fprintf(stderr, kConcurrencyHint, rt->srv->functions_max_running);
    }
    if (out_http_status) *out_http_status = FEMU_SVC_AUTH_BLOCKING_CAPACITY;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "function %s is at its concurrency limit; retry later", def->name);
    return false;
  }

  int bfd = socket(AF_INET, SOCK_STREAM, 0);
  if (bfd < 0 || !femu_set_nonblocking_cloexec(bfd)) {
    if (bfd >= 0) close(bfd);
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function unavailable");
    return false;
  }

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons(rt_function_port(rt, def));
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  int cr = connect(bfd, (struct sockaddr *)&addr, sizeof(addr));
  if (cr < 0 && errno != EINPROGRESS) {
    close(bfd);
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function unreachable");
    return false;
  }

  fn_dynbuf_t body;
  fn_db_init(&body, femu_fn_rt_allocation_hint(user_record_json.len, event_context_json.len, 512U, SIZE_MAX));
  bool prod_token = rt->srv->blocking_kid[0] != 0;
  /* Both bundled runners consume JWTs. Preserve plain emulator events for custom Node commands. */
  bool python = rt->sources[rt->owner[def - rt->registry.defs]].python;
  if (femu_fn_worker_blocking_jwt(prod_token, rt_strict(rt), python, rt->runner_argv != NULL)) {
    fn_dynbuf_t ctx_buf;
    fn_db_init(&ctx_buf, femu_fn_rt_allocation_hint(event_context_json.len, 0U, 64U, SIZE_MAX));
    if (ctx_buf.oom ||
        !rt_append_filtered_blocking_context(&ctx_buf, event_context_json, token_mask) ||
        ctx_buf.oom) {
      fn_db_free(&ctx_buf);
      fn_db_free(&body);
      close(bfd);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function context filtering failed");
      return false;
    }
    int64_t iat = (int64_t)time(NULL);
    int64_t exp = iat + 300;
    uint64_t seq = ++rt->next_blocking_event_seq;
    const char *ev_name = blocking_kind == (uint8_t)FEMU_FN_BLOCK_BEFORE_CREATE       ? "beforeCreate"
                          : blocking_kind == (uint8_t)FEMU_FN_BLOCK_BEFORE_SIGN_IN    ? "beforeSignIn"
                          : blocking_kind == (uint8_t)FEMU_FN_BLOCK_BEFORE_SEND_EMAIL ? "beforeSendEmail"
                                                                                       : "beforeSendSms";
    fn_dynbuf_t aud_buf, iss_buf, ev_id_buf, claims;
    fn_db_init(&aud_buf, 256U);
    fn_db_init(&iss_buf, 128U);
    fn_db_init(&ev_id_buf, 64U);
    fn_db_init(&claims, femu_fn_rt_allocation_hint(user_record_json.len, ctx_buf.len, 512U, SIZE_MAX));
    fn_db_printf(&aud_buf, "https://%s-%s.cloudfunctions.net/%s", def->region, rt->srv->project_id, def->name);
    fn_db_printf(&iss_buf, "https://securetoken.google.com/%s", rt->srv->project_id);
    fn_db_printf(&ev_id_buf, "fireemu-blocking-%" PRIx64 "-%" PRIu64, rt->event_seed, seq);

    fn_db_puts(&claims, "{\"aud\":");
    fn_db_put_json_str(&claims, aud_buf.buf ? aud_buf.buf : "", aud_buf.len);
    fn_db_puts(&claims, ",\"iss\":");
    fn_db_put_json_str(&claims, iss_buf.buf ? iss_buf.buf : "", iss_buf.len);
    fn_db_printf(&claims, ",\"iat\":%" PRId64 ",\"exp\":%" PRId64 ",\"event_id\":", iat, exp);
    fn_db_put_json_str(&claims, ev_id_buf.buf ? ev_id_buf.buf : "", ev_id_buf.len);
    fn_db_puts(&claims, ",\"event_type\":");
    fn_db_put_json_str(&claims, ev_name, strlen(ev_name));
    fn_db_puts(&claims, ",\"user_agent\":\"NotYetSupportedInFirebaseAuthEmulator\",\"ip_address\":\"127.0.0.1\",\"locale\":\"und\"");

    bool claims_ok = !aud_buf.oom && !iss_buf.oom && !ev_id_buf.oom && !claims.oom;
    fn_db_free(&aud_buf);
    fn_db_free(&iss_buf);
    fn_db_free(&ev_id_buf);

    femu_arena_t parse_arena;
    bool arena_ready = claims_ok && femu_arena_init(&parse_arena, user_record_json.len + ctx_buf.len + 1024U);
    claims_ok = arena_ready;

    if (claims_ok && user_record_json.len > 0U) {
      femu_json_val_t uval;
      if (femu_json_parse(user_record_json, &parse_arena, &uval) != FEMU_JSON_OK || uval.kind != FEMU_JSON_OBJECT) {
        claims_ok = false;
      } else if (uval.u.object_val.count > 0U) {
        const femu_json_val_t *uid = femu_json_object_get(&uval, femu_slice_from_cstr("uid"));
        if (uid != NULL && uid->kind == FEMU_JSON_STRING && uid->u.str_val.len > 0U) {
          fn_db_puts(&claims, ",\"sub\":");
          fn_db_put_json_str(&claims, (const char *)uid->u.str_val.ptr, uid->u.str_val.len);
        }
        fn_db_puts(&claims, ",\"user_record\":");
        rt_append_prod_blocking_user_record(&claims, &uval);
        bool first = false;
        if (blocking_kind != FEMU_FN_BLOCK_BEFORE_SEND_SMS)
          rt_append_json_str_member(&claims, "tenant_id", femu_json_object_get(&uval, femu_slice_from_cstr("tenantId")), &first);
      }
    }
    if (claims_ok && ctx_buf.len > 0U) {
      femu_json_val_t cval;
      if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)ctx_buf.buf, ctx_buf.len), &parse_arena, &cval) != FEMU_JSON_OK ||
          cval.kind != FEMU_JSON_OBJECT) {
        claims_ok = false;
      } else {
        bool dummy = false;
        rt_append_json_str_member(&claims, "email", femu_json_object_get(&cval, femu_slice_from_cstr("email")), &dummy);
        rt_append_json_str_member(&claims, "phone_number", femu_json_object_get(&cval, femu_slice_from_cstr("phoneNumber")), &dummy);
        rt_append_json_str_member(&claims, "sms_type", femu_json_object_get(&cval, femu_slice_from_cstr("smsType")), &dummy);
        rt_append_json_str_member(&claims, "email_type", femu_json_object_get(&cval, femu_slice_from_cstr("emailType")), &dummy);
        rt_append_json_str_member(&claims, "sign_in_method", femu_json_object_get(&cval, femu_slice_from_cstr("signInMethod")), &dummy);
        rt_append_json_str_member(&claims, "tenant_id", femu_json_object_get(&cval, femu_slice_from_cstr("tenantId")), &dummy);
        const femu_json_val_t *profile = femu_json_object_get(&cval, femu_slice_from_cstr("rawUserInfo"));
        rt_append_json_str_member(&claims, "raw_user_info", profile, &dummy);
        const femu_json_val_t *method = femu_json_object_get(&cval, femu_slice_from_cstr("signInMethod"));
        if (profile && profile->kind == FEMU_JSON_STRING && method && method->kind == FEMU_JSON_STRING &&
            method->u.str_val.len >= 5U && (!memcmp(method->u.str_val.ptr, "oidc.", 5) || !memcmp(method->u.str_val.ptr, "saml.", 5))) {
          femu_json_val_t attributes;
          if (femu_json_parse(profile->u.str_val, &parse_arena, &attributes) != FEMU_JSON_OK ||
              attributes.kind != FEMU_JSON_OBJECT) claims_ok = false;
          else {
            fn_db_puts(&claims, ",\"sign_in_attributes\":");
            fn_db_append(&claims, (const char *)profile->u.str_val.ptr, profile->u.str_val.len);
          }
        }
        const femu_json_val_t *cred = femu_json_object_get(&cval, femu_slice_from_cstr("credential"));
        if (cred != NULL && cred->kind == FEMU_JSON_OBJECT) {
          rt_append_json_str_member(&claims, "oauth_access_token", femu_json_object_get(cred, femu_slice_from_cstr("accessToken")), &dummy);
          rt_append_json_str_member(&claims, "oauth_id_token", femu_json_object_get(cred, femu_slice_from_cstr("idToken")), &dummy);
          rt_append_json_str_member(&claims, "oauth_refresh_token", femu_json_object_get(cred, femu_slice_from_cstr("refreshToken")), &dummy);
        }
      }
    }
    if (arena_ready) femu_arena_destroy(&parse_arena);
    fn_db_free(&ctx_buf);
    fn_db_puts(&claims, "}");
    if (claims.oom) claims_ok = false;

    femu_arena_t jwt_arena;
    bool signed_ok = false;
    femu_slice_t hdr_b64 = {0}, pay_b64 = {0}, sig_b64 = {0};
    if (claims_ok && femu_arena_init(&jwt_arena, claims.len * 2U + 1024U)) {
      char kHdr[80];
      if (!prod_token) snprintf(kHdr, sizeof kHdr, "{\"alg\":\"none\",\"typ\":\"JWT\"}");
      else snprintf(kHdr, sizeof kHdr, "{\"alg\":\"RS256\",\"kid\":\"%s\",\"typ\":\"JWT\"}", rt->srv->blocking_kid);
      if (femu_base64url_encode(femu_slice_from_cstr(kHdr), &jwt_arena, &hdr_b64) == FEMU_CRYPTO_OK &&
          femu_base64url_encode(femu_slice_from_bytes((const uint8_t *)claims.buf, claims.len), &jwt_arena, &pay_b64) ==
              FEMU_CRYPTO_OK) {
        fn_dynbuf_t signing_input;
        fn_db_init(&signing_input, femu_fn_rt_allocation_hint(hdr_b64.len, pay_b64.len, 4U, SIZE_MAX));
        fn_db_append(&signing_input, (const char *)hdr_b64.ptr, hdr_b64.len);
        fn_db_puts(&signing_input, ".");
        fn_db_append(&signing_input, (const char *)pay_b64.ptr, pay_b64.len);
        uint8_t sig_raw[FEMU_RSA2048_BYTES];
        if (!signing_input.oom && (!prod_token || (
            femu_rsa2048_sign_pkcs1_sha256(&rt->srv->blocking_key,
                                           femu_slice_from_bytes((const uint8_t *)signing_input.buf, signing_input.len),
                                           sig_raw) &&
            femu_base64url_encode(femu_slice_from_bytes(sig_raw, sizeof(sig_raw)), &jwt_arena, &sig_b64) ==
                FEMU_CRYPTO_OK))) {
          fn_db_puts(&body, "{\"data\":{\"jwt\":\"");
          fn_db_append(&body, (const char *)hdr_b64.ptr, hdr_b64.len);
          fn_db_puts(&body, ".");
          fn_db_append(&body, (const char *)pay_b64.ptr, pay_b64.len);
          fn_db_puts(&body, ".");
          if (prod_token) fn_db_append(&body, (const char *)sig_b64.ptr, sig_b64.len);
          fn_db_puts(&body, "\"}}");
          signed_ok = !body.oom;
        }
        fn_db_free(&signing_input);
      }
      femu_arena_destroy(&jwt_arena);
    }
    fn_db_free(&claims);
    if (!signed_ok) {
      fn_db_free(&body);
      close(bfd);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function token signing failed");
      return false;
    }
  } else {
    fn_db_puts(&body, "{\"data\":{\"user\":");
    if (user_record_json.len > 0U) {
      fn_db_append(&body, (const char *)user_record_json.ptr, user_record_json.len);
    } else {
      fn_db_puts(&body, "{}");
    }
    fn_db_puts(&body, ",\"context\":");
    if (!rt_append_filtered_blocking_context(&body, event_context_json, token_mask)) {
      fn_db_free(&body);
      close(bfd);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function context filtering failed");
      return false;
    }
    fn_db_puts(&body, "}}");
  }

  uint64_t blocking_req_id = ++rt->next_blocking_req_id;
  fn_dynbuf_t req_wire;
  fn_db_init(&req_wire, femu_fn_rt_allocation_hint(body.len, 0U, 512U, SIZE_MAX));
  fn_db_printf(&req_wire,
               "POST /%s/%s/%s HTTP/1.1\r\n"
               "Host: 127.0.0.1:%u\r\n"
               "X-Fireemu-Runner-Secret: %s\r\n"
               "X-Fireemu-Blocking-Request-Id: %" PRIu64 "\r\n"
               "Content-Type: %s\r\n"
               "%s"
               "Connection: close\r\n"
               "Content-Length: %zu\r\n\r\n",
               rt->srv->project_id,
               def->region,
               def->name,
               (unsigned)rt_function_port(rt, def),
               rt->runner_secret,
               blocking_req_id,
               prod_token ? "application/json; charset=utf-8" : "application/json",
               prod_token ? "User-Agent: Google-Firebase\r\n" : "",
               body.len);
  fn_db_append(&req_wire, body.buf, body.len);
  fn_db_free(&body);
  if (req_wire.oom) {
    fn_db_free(&req_wire);
    close(bfd);
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "Blocking function request allocation failed");
    return false;
  }

  bool own_timeout_first = true;
  uint64_t deadline = rt_mono_ms() + femu_fn_blocking_wait_ms(def->timeout_ms, rt_strict(rt), &own_timeout_first);
  size_t wpos = 0U;
  fn_dynbuf_t resp;
  fn_db_init(&resp, 2048U);
  bool eof_seen = false;
  bool io_err = false;
  rt_python_lease_t lease = {0};
  rt_python_acquire(rt, &lease);
  /* The control view reports at most the first 64 roots. */
  if (rt->active_blocking_count < sizeof(rt->blocking_ids) / sizeof(rt->blocking_ids[0]))
    rt->blocking_ids[rt->active_blocking_count] = blocking_req_id;
  const bool secret_call = def->has_secrets;
  rt->active_secret_calls += secret_call;
  rt->active_blocking_count++;

  while (!rt_is_stopping(rt) && !eof_seen && !io_err) {
    /* Nested calls may have kept us off the socket past the deadline. Drain once without writing or waiting. */
    bool expired = rt_mono_ms() >= deadline;
    bool made_progress = false;
    while (!expired && wpos < req_wire.len) {
      ssize_t w = write(bfd, req_wire.buf + wpos, req_wire.len - wpos);
      uint32_t step = femu_fn_rt_write_step(w, errno == EINTR, errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOTCONN);
      if (w > 0) {
        wpos += (size_t)w;
        made_progress = true;
      } else if (step == 1U) {
        continue;
      } else if (step == 2U) {
        break;
      } else {
        io_err = true;
        break;
      }
    }

    /* Finish the loopback request before another signup can suspend this frame with its request unsent. */
    if (!expired && !io_err && wpos < req_wire.len) {
      struct pollfd connect_fd = {.fd = bfd, .events = POLLOUT};
      if (poll(&connect_fd, 1, 5) < 0 && errno != EINTR) io_err = true;
      continue;
    }

    char rbuf[4096];
    for (;;) {
      ssize_t r = read(bfd, rbuf, sizeof(rbuf));
      uint32_t step = femu_fn_rt_read_step(r, errno == EINTR, errno == EAGAIN || errno == EWOULDBLOCK);
      if (step == 0U) {
        if ((size_t)r > FEMU_AUTH_BLOCKING_RESPONSE_LIMIT - resp.len) {
          io_err = true;
          break;
        }
        fn_db_append(&resp, rbuf, (size_t)r);
        made_progress = true;
      } else if (step == 4U) {
        eof_seen = true;
        break;
      } else if (step == 1U) {
        continue;
      } else if (step == 2U) {
        break;
      } else {
        io_err = true;
        break;
      }
    }

    if (expired) break;
    if (!eof_seen && !io_err && !rt_is_stopping(rt)) {
      /* Pump re-entrant server connections + worker stdio pipes so SDK calls inside Blocking Auth complete! */
      femu_server_pump_reentrant_once(rt->srv, made_progress ? 0 : 5);
    }
  }

  rt_python_release(rt, &lease);
  rt->active_secret_calls -= secret_call;
  if (rt->active_blocking_count > 0U) rt->active_blocking_count--;
  fn_db_free(&req_wire);
  close(bfd);

  if (rt_is_stopping(rt) || !eof_seen || io_err || resp.oom) {
    fn_db_free(&resp);
    bool elapsed = !rt_is_stopping(rt) && !eof_seen && !io_err;
    if (elapsed) {
      bool isolated = femu_function_workers(rt->srv->services.profile.functions_isolation_function,
                                            rt->runner_argv != NULL);
      /* A timed-out retired worker must not recycle its replacement. */
      uint32_t action = femu_fn_rt_timeout_action(rt->is_python && lease.generation != rt->python_generation, isolated);
      if (action == 1U) {
        fn_dynbuf_t kill_msg;
        fn_db_init(&kill_msg, 128U);
        fn_db_puts(&kill_msg, "{\"type\":\"worker:recycle\",\"function\":");
        fn_db_put_json_str(&kill_msg, def->name, strlen(def->name));
        fn_db_puts(&kill_msg, ",\"region\":");
        fn_db_put_json_str(&kill_msg, def->region, strlen(def->region));
        char rbuf[64];
        (void)snprintf(rbuf, sizeof(rbuf), ",\"requestId\":\"%" PRIu64 "\"", blocking_req_id);
        fn_db_puts(&kill_msg, rbuf);
        fn_db_puts(&kill_msg, "}");
        bool sent = !kill_msg.oom && rt_send_ipc_json(rt, kill_msg.buf, kill_msg.len);
        fn_db_free(&kill_msg);
        if (!sent) rt_recover_after_worker_death(rt, "blocking auth function timed out");
      } else if (action == 2U) {
        rt_recover_after_worker_death(rt, "blocking auth function timed out");
      }
    }
    uint32_t failure = femu_fn_rt_blocking_failure(elapsed, rt_strict(rt), own_timeout_first);
    if (failure != 503U) {
      /* Production's answers (reference `BlockingFunctionFailure::function_timeout` and `::timeout`): the function's
       * own platform stops it first with a 5xx, or Identity Platform's deadline elapses with its own 400. */
      if (out_http_status) *out_http_status = (uint16_t)failure;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "DEADLINE_EXCEEDED");
      if (out_err_msg) {
        snprintf(out_err_msg, err_msg_cap, "%s",
                 own_timeout_first ? "Function timeout exceeded." : "Cloud function deadline exceeded.");
      }
      return false;
    }
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
    return false;
  }

  /* Only a clean EOF reaches here. Explicit framing must still be complete, and
   * a successful response must contain a full JSON object even when close-delimited. */
  rt_http_resp_hdr_t bhdr;
  int hrc = rt_parse_http_resp_headers((const uint8_t *)(resp.buf ? resp.buf : ""), resp.len, &bhdr);
  if (hrc != 1) {
    fn_db_free(&resp);
    if (out_http_status) *out_http_status = 503U;
    if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
    if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
    return false;
  }

  fn_dynbuf_t chunk_dec;
  fn_db_init(&chunk_dec, 0U);
  const char *json_body = NULL;
  size_t json_len = 0U;
  if (!bhdr.is_chunked) {
    uint64_t body_len;
    if (!femu_fn_rt_body_window(resp.len - bhdr.header_end, bhdr.has_content_length, bhdr.content_length, &body_len)) {
      fn_db_free(&resp);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
      return false;
    }
    json_body = resp.buf + bhdr.header_end;
    json_len = (size_t)body_len;
  } else {
    size_t consumed = 0U;
    rt_chunk_progress_t chunk_progress;
    fn_db_init(&chunk_dec, 256U);
    int chunk_rc = rt_parse_chunked_body((const uint8_t *)(resp.buf + bhdr.header_end),
                                         resp.len - bhdr.header_end,
                                         &chunk_dec,
                                         &consumed,
                                         &chunk_progress);
    /* The reference's decoder (`fireemu-adapter-functions` `http.rs` `decode_chunked`) ends the body at the zero-size
     * last chunk: every data chunk before it arrived whole, and what follows it (trailers, the final empty line) is
     * not read. A body cut inside a data chunk never reaches the last chunk and is still refused. */
    if ((chunk_rc != 1 && !chunk_progress.last_chunk_seen) || chunk_dec.oom) {
      fn_db_free(&chunk_dec);
      fn_db_free(&resp);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
      return false;
    }
    json_body = chunk_dec.buf ? chunk_dec.buf : "";
    json_len = chunk_dec.len;
  }

  uint16_t st_code = bhdr.status_code;
  if (st_code == 200U) {
    bool valid_obj = false;
    if (femu_fn_rt_overrides_fit(json_len, out_overrides_json != NULL, overrides_cap)) {
      femu_arena_t varena;
      if (femu_arena_init(&varena, json_len * 2U + 1024U)) {
        femu_json_val_t jroot;
        if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)json_body, json_len), &varena, &jroot) ==
                FEMU_JSON_OK &&
            jroot.kind == FEMU_JSON_OBJECT) {
          valid_obj = true;
        }
        femu_arena_destroy(&varena);
      }
    }
    if (!valid_obj) {
      fn_db_free(&chunk_dec);
      fn_db_free(&resp);
      if (out_http_status) *out_http_status = 503U;
      if (out_err_status) snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
      if (out_err_msg) snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
      return false;
    }
    if (out_http_status) *out_http_status = 200U;
    if (out_overrides_json && overrides_cap > 0U) {
      memcpy(out_overrides_json, json_body, json_len);
      out_overrides_json[json_len] = '\0';
    }
    fn_db_free(&chunk_dec);
    fn_db_free(&resp);
    return true;
  }

  femu_arena_t arena;
  if (femu_arena_init(&arena, 4096U)) {
    femu_json_val_t jroot;
    if (femu_json_parse(femu_slice_from_bytes((const uint8_t *)json_body, json_len), &arena, &jroot) ==
            FEMU_JSON_OK &&
        jroot.kind == FEMU_JSON_OBJECT) {
      const femu_json_val_t *jerr = femu_json_object_get(&jroot, femu_slice_from_cstr("error"));
      if (jerr && jerr->kind == FEMU_JSON_OBJECT) {
        const femu_json_val_t *jst = femu_json_object_get(jerr, femu_slice_from_cstr("status"));
        const femu_json_val_t *jmsg = femu_json_object_get(jerr, femu_slice_from_cstr("message"));
        if (jst && jst->kind == FEMU_JSON_STRING && out_err_status && err_status_cap > 0U) {
          size_t n = femu_fn_rt_clip(jst->u.str_val.len, err_status_cap - 1U);
          memcpy(out_err_status, jst->u.str_val.ptr, n);
          out_err_status[n] = '\0';
        }
        if (jmsg && jmsg->kind == FEMU_JSON_STRING && out_err_msg && err_msg_cap > 0U) {
          size_t n = femu_fn_rt_clip(jmsg->u.str_val.len, err_msg_cap - 1U);
          memcpy(out_err_msg, jmsg->u.str_val.ptr, n);
          out_err_msg[n] = '\0';
        }
      }
    }
    femu_arena_destroy(&arena);
  }
  if (out_http_status) *out_http_status = st_code;
  if (out_err_status && err_status_cap > 0U && out_err_status[0] == '\0') {
    snprintf(out_err_status, err_status_cap, "UNAVAILABLE");
  }
  if (out_err_msg && err_msg_cap > 0U && out_err_msg[0] == '\0') {
    snprintf(out_err_msg, err_msg_cap, "An unexpected error occurred.");
  }
  fn_db_free(&chunk_dec);
  fn_db_free(&resp);
  return false;
}

