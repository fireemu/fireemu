#ifndef FEMU_H2_REST_H
#define FEMU_H2_REST_H

#ifndef C2PULSE

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_wire.h"
#include "femu_wire_emit.h"
#include "femu_bytes_decide.h"

static inline bool femu_h2_rest_name_ieq(femu_slice_t name, const char *lower) {
  return femu_bytes_ieq_lower(name.ptr, name.len, (const uint8_t *)lower, strlen(lower));
}

/* RFC 9113 section 8.2.2: connection-specific headers and pseudo-headers are forbidden in HTTP/2 responses. */
static inline bool femu_h2_is_forbidden_resp_header(femu_slice_t name) {
  if (name.len == 0U || name.ptr == NULL || name.ptr[0] == (uint8_t)':') return true;
  return femu_h2_rest_name_ieq(name, "connection") ||
         femu_h2_rest_name_ieq(name, "keep-alive") ||
         femu_h2_rest_name_ieq(name, "proxy-connection") ||
         femu_h2_rest_name_ieq(name, "transfer-encoding") ||
         femu_h2_rest_name_ieq(name, "upgrade") ||
         femu_h2_rest_name_ieq(name, "te");
}

static inline size_t femu_h2_rest_prefix_int(uint8_t *dst, uint8_t mask_bits, uint8_t pbits, size_t val) {
  size_t max_p = ((size_t)1U << pbits) - 1U;
  if (val < max_p) {
    dst[0] = (uint8_t)(mask_bits | (uint8_t)val);
    return 1U;
  }
  dst[0] = (uint8_t)(mask_bits | (uint8_t)max_p);
  size_t pos = 1U;
  val -= max_p;
  while (val >= 128U) {
    dst[pos++] = (uint8_t)(0x80U | (val & 0x7FU));
    val >>= 7U;
  }
  dst[pos++] = (uint8_t)val;
  return pos;
}

/* Build a heap-owned `femu_http1_req_t` and backing string blob from decoded HTTP/2 request headers.
 * Splits `:path` at `?` into `path_raw`/`query_raw` and maps `:authority` to `host` when no explicit `host`
 * header is present. The decoder admits at most FEMU_HTTP1_MAX_HEADERS fields with `:authority` counted, so every field
 * fits; a list that does not is refused, not cut. Caller frees `*out_blob` and `*out_req`. */
static inline bool femu_h2_build_rest_request(const femu_h2_req_headers_t *hdrs,
                                              uint8_t **out_blob,
                                              size_t *out_blob_len,
                                              femu_http1_req_t **out_req) {
  if (hdrs == NULL || out_blob == NULL || out_blob_len == NULL || out_req == NULL) return false;
  if (hdrs->method.len == 0U || hdrs->path.len == 0U) return false;

  if (hdrs->extra_count > FEMU_HTTP1_MAX_HEADERS) return false;
  femu_http_header_t list[FEMU_HTTP1_MAX_HEADERS + 6U]; /* the extras, the five named fields and the host */
  size_t count = 0U;
  char cl_buf[24];
  bool has_host = false;

  if (hdrs->content_type.len > 0U) {
    list[count++] = (femu_http_header_t){femu_slice_from_cstr("content-type"), hdrs->content_type};
  }
  if (hdrs->authorization.len > 0U) {
    list[count++] = (femu_http_header_t){femu_slice_from_cstr("authorization"), hdrs->authorization};
  }
  if (hdrs->origin_count == 1U) {
    list[count++] = (femu_http_header_t){femu_slice_from_cstr("origin"), hdrs->origin};
  }
  if (hdrs->te.len > 0U) {
    list[count++] = (femu_http_header_t){femu_slice_from_cstr("te"), hdrs->te};
  }
  if (hdrs->has_content_length) {
    int cn = snprintf(cl_buf, sizeof(cl_buf), "%llu", (unsigned long long)hdrs->content_length);
    if (cn > 0 && (size_t)cn < sizeof(cl_buf)) {
      list[count++] = (femu_http_header_t){femu_slice_from_cstr("content-length"),
                                           femu_slice_from_bytes((const uint8_t *)cl_buf, (size_t)cn)};
    }
  }
  for (size_t i = 0U; i < hdrs->extra_count; i++) {
    if (femu_h2_rest_name_ieq(hdrs->extras[i].name, "host")) has_host = true;
    list[count++] = hdrs->extras[i];
  }
  if (!has_host && hdrs->authority.len > 0U) {
    list[count++] = (femu_http_header_t){femu_slice_from_cstr("host"), hdrs->authority};
  }
  if (count > FEMU_HTTP1_MAX_HEADERS) return false;

  size_t total = hdrs->method.len + hdrs->path.len;
  for (size_t i = 0U; i < count; i++) {
    if (!femu_bytes_budget_fits(list[i].name.len, list[i].value.len, total, 2U * FEMU_HTTP1_MAX_HEADER_BYTES)) {
      return false;
    }
    total += list[i].name.len + list[i].value.len;
  }

  femu_http1_req_t *req = (femu_http1_req_t *)calloc(1U, sizeof(femu_http1_req_t));
  uint8_t *blob = (uint8_t *)malloc(total > 0U ? total : 1U);
  if (req == NULL || blob == NULL) {
    free(req);
    free(blob);
    return false;
  }

  size_t pos = 0U;
  memcpy(blob + pos, hdrs->method.ptr, hdrs->method.len);
  req->method = femu_slice_from_bytes(blob + pos, hdrs->method.len);
  pos += hdrs->method.len;

  memcpy(blob + pos, hdrs->path.ptr, hdrs->path.len);
  req->target = femu_slice_from_bytes(blob + pos, hdrs->path.len);
  pos += hdrs->path.len;

  size_t plen = femu_bytes_find_byte(req->target.ptr, req->target.len, 0U, (uint8_t)'?');
  if (plen < req->target.len) {
    req->path_raw = femu_slice_from_bytes(req->target.ptr, plen);
    req->query_raw = femu_slice_from_bytes(req->target.ptr + plen + 1U, req->target.len - plen - 1U);
  } else {
    req->path_raw = req->target;
    req->query_raw = femu_slice_from_bytes(NULL, 0U);
  }

  for (size_t i = 0U; i < count; i++) {
    memcpy(blob + pos, list[i].name.ptr, list[i].name.len);
    req->headers[i].name = femu_slice_from_bytes(blob + pos, list[i].name.len);
    pos += list[i].name.len;
    if (list[i].value.len > 0U) {
      memcpy(blob + pos, list[i].value.ptr, list[i].value.len);
      req->headers[i].value = femu_slice_from_bytes(blob + pos, list[i].value.len);
      pos += list[i].value.len;
    } else {
      req->headers[i].value = femu_slice_from_bytes(NULL, 0U);
    }
  }
  req->header_count = count;
  req->http_minor = 1U;
  req->keep_alive = true;
  req->headers_complete = true;

  *out_blob = blob;
  *out_blob_len = pos;
  *out_req = req;
  return true;
}

/* Encode an HTTP/2 REST response header block into `HEADERS` (+ `CONTINUATION` if needed) frames.
 * Lowercases all field names, strips RFC 9113 section 8.2.2 connection-specific headers, sets
 * `END_STREAM` on `HEADERS` when `body_len == 0`, and emits `content-length` unless omitted by status. */
static inline bool femu_h2_encode_rest_headers_frames(uint32_t stream_id,
                                                      uint16_t status,
                                                      const char *content_type,
                                                      const femu_http_header_t *extra_headers,
                                                      size_t extra_count,
                                                      size_t body_len,
                                                      uint32_t peer_max_frame_size,
                                                      uint8_t **out_frames,
                                                      size_t *out_frames_len) {
  if (out_frames == NULL || out_frames_len == NULL || !wire_reply_stream_ok(stream_id) || status < 100U || status > 999U) {
    return false;
  }
  uint32_t length_rule = wire_length_rule(status, body_len > 0U);
  if (length_rule == 2U) return false;

  bool has_cl = false;
  size_t ct_len = content_type != NULL ? strlen(content_type) : 0U;
  if (ct_len > 0U && femu_wire_has_header_ctl((const uint8_t *)content_type, ct_len)) return false;

  size_t hpack_cap = 64U + ct_len;
  for (size_t i = 0U; i < extra_count; i++) {
    if (femu_h2_is_forbidden_resp_header(extra_headers[i].name)) continue;
    if (femu_wire_has_strict_ctl(extra_headers[i].name.ptr, extra_headers[i].name.len) ||
        femu_wire_has_header_ctl(extra_headers[i].value.ptr, extra_headers[i].value.len)) {
      continue;
    }
    if (femu_h2_rest_name_ieq(extra_headers[i].name, "content-length")) has_cl = true;
    if (!femu_bytes_budget_fits(extra_headers[i].name.len, extra_headers[i].value.len, hpack_cap, SIZE_MAX / 32U)) return false;
    hpack_cap += 24U + extra_headers[i].name.len + extra_headers[i].value.len;
  }

  uint8_t *blk = (uint8_t *)malloc(hpack_cap);
  if (blk == NULL) return false;
  size_t bp = wire_status_field(blk, status, true);

  /* content-type (static index 31) */
  if (ct_len > 0U) {
    blk[bp++] = 0x0FU;
    blk[bp++] = 0x10U;
    bp += femu_h2_rest_prefix_int(blk + bp, 0x00U, 7U, ct_len);
    memcpy(blk + bp, content_type, ct_len);
    bp += ct_len;
  }

  /* content-length (static index 28) */
  if (length_rule == 0U && !has_cl) {
    char cl_str[24];
    int cn = snprintf(cl_str, sizeof(cl_str), "%zu", body_len);
    if (cn <= 0 || (size_t)cn >= sizeof(cl_str)) {
      free(blk);
      return false;
    }
    blk[bp++] = 0x0FU;
    blk[bp++] = 0x0DU;
    bp += femu_h2_rest_prefix_int(blk + bp, 0x00U, 7U, (size_t)cn);
    memcpy(blk + bp, cl_str, (size_t)cn);
    bp += (size_t)cn;
  }

  /* Extra response headers (lowercased, connection-specific headers filtered out). */
  for (size_t i = 0U; i < extra_count; i++) {
    femu_slice_t hn = extra_headers[i].name;
    femu_slice_t hv = extra_headers[i].value;
    if (femu_h2_is_forbidden_resp_header(hn)) continue;
    if (femu_wire_has_strict_ctl(hn.ptr, hn.len) || femu_wire_has_header_ctl(hv.ptr, hv.len)) continue;
    blk[bp++] = 0x00U;
    bp += femu_h2_rest_prefix_int(blk + bp, 0x00U, 7U, hn.len);
    wire_lower_copy(blk + bp, hn.ptr, hn.len);
    bp += hn.len;
    bp += femu_h2_rest_prefix_int(blk + bp, 0x00U, 7U, hv.len);
    if (hv.len > 0U) {
      memcpy(blk + bp, hv.ptr, hv.len);
      bp += hv.len;
    }
  }

  const uint32_t frame_lim = wire_fragment_limit(peer_max_frame_size);
  uint8_t *frames = (uint8_t *)malloc((size_t)wire_fragmented_size(bp, frame_lim));
  if (frames == NULL) {
    free(blk);
    return false;
  }

  size_t off = 0U;
  size_t fpos = 0U;
  do {
    uint8_t fflags = 0U;
    uint32_t chunk = wire_fragment(bp - off, frame_lim, off == 0U, body_len == 0U, &fflags);
    if (off > hpack_cap || chunk > hpack_cap - off || chunk > bp - off) {
      free(frames);
      free(blk);
      return false;
    }
    femu_h2_write_frame_header(frames + fpos, chunk, off == 0U ? FEMU_H2_FRAME_HEADERS : FEMU_H2_FRAME_CONTINUATION,
                               fflags, stream_id);
    fpos += 9U;
    memcpy(frames + fpos, blk + off, chunk);
    fpos += chunk;
    off += chunk;
  } while (off < bp);

  free(blk);
  *out_frames = frames;
  *out_frames_len = fpos;
  return true;
}

#endif /* !C2PULSE */

#endif /* FEMU_H2_REST_H */
