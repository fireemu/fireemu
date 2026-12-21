/* Parse each length-prefixed input with the product HTTP/1.1 request parser and print one JSON line per input.
 *
 * Input: records of a 4-byte big-endian length followed by that many bytes.
 * Output: {"verdict": accept|refuse|host|incomplete, "error", "status", "method", "target", "minor", "headers",
 * "body", "consumed", "keep_alive"}. Every well-formed Host name is admitted, so `host` marks only a Host the guard cannot
 * parse or a repeated one under HTTP/1.0. Chunked framing is enabled as on the Storage listener. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_wire.h"

#define DRIVER_MAX_BODY (16U * 1024U * 1024U)

static const char *error_name(femu_wire_err_t e) {
  switch (e) {
    case FEMU_WIRE_OK: return "ok";
    case FEMU_WIRE_NEED_MORE: return "need_more";
    case FEMU_WIRE_ERR_CONTROL_CHAR: return "control_char";
    case FEMU_WIRE_ERR_BAD_REQUEST: return "bad_request";
    case FEMU_WIRE_ERR_HEADER_TOO_LARGE: return "header_too_large";
    case FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE: return "payload_too_large";
    case FEMU_WIRE_ERR_SMUGGLING_HEADERS: return "smuggling_headers";
    case FEMU_WIRE_ERR_UNSUPPORTED_CODING: return "unsupported_coding";
    case FEMU_WIRE_ERR_HOST_FORBIDDEN: return "host_forbidden";
    default: return "other";
  }
}

static void put_hex(const uint8_t *p, size_t n) {
  for (size_t i = 0U; i < n; i++) printf("%02x", p[i]);
}

static void put_json_bytes(femu_slice_t s) {
  /* Method and target are token or visible ASCII once accepted; escape anything else. */
  putchar('"');
  for (size_t i = 0U; i < s.len; i++) {
    uint8_t c = s.ptr[i];
    if (c == '"' || c == '\\') printf("\\%c", c);
    else if (c < 0x20U || c >= 0x7fU) printf("\\u%04x", c);
    else putchar(c);
  }
  putchar('"');
}

static void parse_one(const uint8_t *p, size_t n, const femu_host_policy_t *policy) {
  static femu_http1_req_t req;
  static uint8_t origin_bytes[FEMU_HTTP1_MAX_HEADER_BYTES];
  femu_http1_origin_t origin = {origin_bytes, sizeof(origin_bytes), 0U};
  femu_wire_err_t rc = femu_http1_parse_request_with_policy(femu_slice_from_bytes(p, n), DRIVER_MAX_BODY, policy,
                                                            true, &origin, &req);
  const char *verdict = rc == FEMU_WIRE_OK ? "accept"
                        : rc == FEMU_WIRE_NEED_MORE ? "incomplete"
                        : rc == FEMU_WIRE_ERR_HOST_FORBIDDEN ? "host"
                                                              : "refuse";
  const char *reason = NULL;
  printf("{\"verdict\":\"%s\",\"error\":\"%s\"", verdict, error_name(rc));
  if (rc != FEMU_WIRE_OK && rc != FEMU_WIRE_NEED_MORE) {
    /* The status the Storage listener answers (`drain_http1_requests` in femu_server.c): the Host guard's 403 and the
     * body limit's 413 are answered there, every other refusal by `femu_http1_parse_error_status`. */
    unsigned status = rc == FEMU_WIRE_ERR_HOST_FORBIDDEN      ? 403U
                      : rc == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE ? 413U
                                                              : (unsigned)femu_http1_parse_error_status(
                                                                    rc, femu_slice_from_bytes(p, n), &reason);
    printf(",\"status\":%u", status);
  }
  if (rc == FEMU_WIRE_OK) {
    printf(",\"method\":");
    put_json_bytes(req.method);
    printf(",\"target\":");
    put_json_bytes(req.target);
    printf(",\"minor\":%u,\"headers\":[", (unsigned)req.http_minor);
    for (size_t i = 0U; i < req.header_count; i++) {
      printf(i ? ",[" : "[");
      put_json_bytes(req.headers[i].name);
      printf(",\"");
      put_hex(req.headers[i].value.ptr, req.headers[i].value.len);
      printf("\"]");
    }
    printf("],\"body\":\"");
    if (req.body_chunked) {
      uint8_t *decoded = malloc(req.chunked_decoded_len + 1U);
      if (decoded == NULL) exit(3);
      size_t got = femu_http1_dechunk(req.body, decoded);
      if (got != req.chunked_decoded_len) exit(4);
      put_hex(decoded, got);
      free(decoded);
    } else {
      put_hex(req.body.ptr, req.body.len);
    }
    printf("\",\"consumed\":%zu,\"keep_alive\":%s", req.consumed_bytes, req.keep_alive ? "true" : "false");
  }
  printf("}\n");
}

int main(void) {
  size_t cap = 1U << 20, len = 0U;
  uint8_t *in = malloc(cap);
  if (in == NULL) return 3;
  for (;;) {
    if (len == cap) {
      cap *= 2U;
      uint8_t *grown = realloc(in, cap);
      if (grown == NULL) return 3;
      in = grown;
    }
    size_t got = fread(in + len, 1, cap - len, stdin);
    if (got == 0U) break;
    len += got;
  }
  if (ferror(stdin)) return 2;
  femu_host_policy_t policy = {0};
  femu_host_entry_t any;
  if (femu_host_parse_entry((const uint8_t *)"*", 1U, &any) != FEMU_HOST_PARSE_OK ||
      !femu_host_policy_push(&policy, &any)) {
    return 3;
  }
  size_t pos = 0U;
  while (pos < len) {
    if (len - pos < 4U) return 2;
    size_t n = ((size_t)in[pos] << 24) | ((size_t)in[pos + 1U] << 16) | ((size_t)in[pos + 2U] << 8) | in[pos + 3U];
    pos += 4U;
    if (len - pos < n) return 2;
    /* A copy of exactly `n` bytes, so a read past the input is caught by sanitizers. */
    uint8_t *one = malloc(n ? n : 1U);
    if (one == NULL) return 3;
    memcpy(one, in + pos, n);
    parse_one(one, n, &policy);
    free(one);
    pos += n;
  }
  femu_host_policy_destroy(&policy);
  free(in);
  return 0;
}
