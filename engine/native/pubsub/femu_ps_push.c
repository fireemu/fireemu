#include "femu_ps_push.h"
#include "femu_ps_parity.h"
#include "femu_ps_push_scan.h"
#include "femu_ps_flow_rules.h"
#include "femu_ps_pb_delivery_rules.h"

#include <stdio.h>
#include <string.h>

#include "femu_clock.h"
#include "femu_ps_registry.h"
#include "femu_ps_rest_json.h"

/* --- The endpoint --- */

/* Rust's `str::parse` / `from_str_radix` for an unsigned type: an optional `+`, then at least one digit of the radix,
 * no overflow past `max`. */
static bool parse_unsigned(femu_slice_t text, unsigned radix, uint64_t max, uint64_t *out) {
  uint64_t value = 0U;
  if (!femu_ps_parse_unsigned(text.ptr, text.len, (uint32_t)radix, max, &value)) return false;
  *out = value;
  return true;
}

/* The port in `s[from..to)`: a decimal u16 as Rust's `str::parse` reads it. */
static bool port_at(const uint8_t *s, size_t from, size_t to, uint16_t *port) {
  uint64_t value = 0U;
  if (!femu_ps_parse_unsigned(s + from, to - from, 10U, 65535U, &value)) return false;
  *port = (uint16_t)value;
  return true;
}

/* Every test is a proved scan of femu_ps_pb_delivery_rules.h or femu_ps_flow_rules.h over `value` (absolute
 * offsets): the authority is `[7, a)` and the path `[a, n)` (`/` when empty). */
bool femu_ps_push_endpoint_parse(femu_slice_t value, femu_ps_push_endpoint_t *out, const char **why) {
  static const uint8_t k_root[1] = {'/'};
  memset(out, 0, sizeof(*out));
  const uint8_t *s = value.ptr;
  size_t n = value.len;
  if (!femu_ps_http_prefix(s, n)) {
    *why = "push endpoint must use http://";
    return false;
  }
  if (n == 7U || femu_ps_has_byte(s, 7U, n, '\r') || femu_ps_has_byte(s, 7U, n, '\n') ||
      femu_ps_has_byte(s, 7U, n, ' ') || femu_ps_has_byte(s, 7U, n, '\t')) {
    *why = "push endpoint is malformed";
    return false;
  }
  size_t a = femu_ps_find_byte(s, 7U, n, '/');
  if (a == 7U || femu_ps_has_byte(s, 7U, a, '@') || femu_ps_has_byte(s, a, n, '#')) {
    *why = "push endpoint is malformed";
    return false;
  }
  size_t host_from = 7U, host_to = a;
  uint16_t port = 80U;
  if (s[7] == '[') {
    size_t close = femu_ps_find_byte(s, 8U, a, ']');
    if (close == a) {
      *why = "push endpoint has an invalid IPv6 host";
      return false;
    }
    host_from = 8U;
    host_to = close;
    if (close + 1U < a && (s[close + 1U] != ':' || !port_at(s, close + 2U, a, &port))) {
      *why = "push endpoint has an invalid port";
      return false;
    }
  } else {
    size_t colon = femu_ps_last_byte(s, 7U, a, ':');
    if (colon != a) {
      host_to = colon;
      if (femu_ps_has_byte(s, 7U, colon, ':')) {
        *why = "IPv6 push endpoints must use brackets";
        return false;
      }
      if (!port_at(s, colon + 1U, a, &port)) {
        *why = "push endpoint has an invalid port";
        return false;
      }
    }
  }
  if (!femu_ps_loopback_host(s, host_from, host_to)) {
    *why = "push endpoint must resolve to loopback";
    return false;
  }
  out->host = femu_slice_from_bytes(s + host_from, host_to - host_from);
  out->port = port;
  out->authority = femu_slice_from_bytes(s + 7U, a - 7U);
  out->path = a < n ? femu_slice_from_bytes(s + a, n - a) : femu_slice_from_bytes(k_root, 1U);
  return true;
}

bool femu_ps_push_is_ack(bool strict, uint16_t status) {
  if (strict) return status == 102U || status == 200U || status == 201U || status == 202U || status == 204U;
  return status >= 200U && status < 300U;
}

int64_t femu_ps_push_backoff_nanos(uint32_t consecutive_failures) {
  if (consecutive_failures == 0U) return 0;
  int64_t millis = FEMU_PS_PUSH_BACKOFF_MIN_MS;
  uint32_t i = 1U;
  /* Doubling stops once the cap is reached, so the value never leaves int64. */
  while (i < consecutive_failures && millis < FEMU_PS_PUSH_BACKOFF_MAX_MS)
    _invariant(1 <= i && i <= consecutive_failures && millis >= 100 && millis < 120000)
    _invariant((_Bool)_inline_pulse(PsPush.doubled (Int64.v $(millis)) (UInt32.v $(consecutive_failures) - UInt32.v $(i)) ==
                                    PsPush.doubled 100 (UInt32.v $(consecutive_failures) - 1)))
    _decreases(consecutive_failures - i)
  {
    millis = millis * 2;
    i++;
  }
  if (millis > FEMU_PS_PUSH_BACKOFF_MAX_MS) millis = FEMU_PS_PUSH_BACKOFF_MAX_MS;
  return millis * 1000000LL;
}

/* --- The request --- */

/* `json_escape_into` (push.rs:585): quote, backslash, \n, \r and \t by name; the other control characters (U+0000 to
 * U+001F and U+007F to U+009F, Rust's `char::is_control`) as \u00XX. */
static void json_escape(femu_ps_buf_t *out, femu_slice_t value) {
  static const char *const k_named[6] = {NULL, "\\\"", "\\\\", "\\n", "\\r", "\\t"};
  size_t i = 0U;
  while (i < value.len) {
    uint8_t c = value.ptr[i];
    bool has_next = i + 1U < value.len;
    uint32_t kind = femu_ps_push_escape(c, has_next, has_next ? value.ptr[i + 1U] : 0U);
    uint32_t control = kind == 7U ? value.ptr[i + 1U] : c;
    size_t width = kind == 7U ? 2U : 1U;
    if (kind == 0U) {
      femu_ps_buf_bytes(out, &c, 1U);
    } else if (kind <= 5U) {
      femu_ps_buf_str(out, k_named[kind]);
    }
    if (kind >= 6U) {
      char escaped[8];
      (void)snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned)control);
      femu_ps_buf_str(out, escaped);
    }
    i += width;
  }
}

void femu_ps_push_body(femu_ps_buf_t *out, femu_slice_t subscription, const femu_ps_stored_t *stored,
                       uint32_t delivery_attempt, bool report_attempt) {
  femu_ps_buf_str(out, "{\"message\":{\"data\":\"");
  femu_ps_base64_std(stored->message.data.ptr, stored->message.data.len, out);
  femu_ps_buf_str(out, "\",\"messageId\":\"");
  json_escape(out, stored->message_id);
  femu_ps_buf_str(out, "\",\"publishTime\":\"");
  char time[FEMU_RFC3339_MAX_BYTES];
  size_t time_len = 0U;
  femu_i128_t instant = {femu_ps_i64_high_word(stored->publish_nanos), (uint64_t)stored->publish_nanos};
  if (femu_format_rfc3339(instant, false, time, &time_len) == FEMU_CLOCK_OK) {
    femu_ps_buf_bytes(out, time, time_len);
  } else {
    /* `LogicalInstant`'s Display outside 0000..9999. */
    char fallback[40];
    (void)snprintf(fallback, sizeof(fallback), "nanos=%lld", (long long)stored->publish_nanos);
    femu_ps_buf_str(out, fallback);
  }
  femu_ps_buf_str(out, "\",\"attributes\":{");
  for (size_t i = 0U; i < stored->message.attr_count; i++) {
    if (i > 0U) femu_ps_buf_str(out, ",");
    femu_ps_buf_str(out, "\"");
    json_escape(out, stored->message.attrs[i].key);
    femu_ps_buf_str(out, "\":\"");
    json_escape(out, stored->message.attrs[i].value);
    femu_ps_buf_str(out, "\"");
  }
  femu_ps_buf_str(out, "}");
  if (stored->message.ordering_key.len > 0U) {
    femu_ps_buf_str(out, ",\"orderingKey\":\"");
    json_escape(out, stored->message.ordering_key);
    femu_ps_buf_str(out, "\"");
  }
  femu_ps_buf_str(out, "},\"subscription\":\"");
  json_escape(out, subscription);
  femu_ps_buf_str(out, "\"");
  if (report_attempt) {
    femu_ps_buf_str(out, ",\"deliveryAttempt\":");
    femu_ps_buf_u64(out, delivery_attempt);
  }
  femu_ps_buf_str(out, "}");
}

static bool name_is(femu_slice_t name, const char *want);

void femu_ps_push_request(femu_ps_buf_t *out, const femu_ps_push_endpoint_t *endpoint, femu_slice_t body,
                          uint32_t mode, femu_slice_t subscription, const femu_ps_stored_t *stored) {
  femu_ps_buf_str(out, "POST ");
  femu_ps_buf_slice(out, endpoint->path);
  femu_ps_buf_str(out, " HTTP/1.1\r\nHost: ");
  femu_ps_buf_slice(out, endpoint->authority);
  if (mode == 3U) {
    char time[FEMU_RFC3339_MAX_BYTES];
    size_t len = 0;
    femu_i128_t instant = {femu_ps_i64_high_word(stored->publish_nanos), (uint64_t)stored->publish_nanos};
    if (femu_format_rfc3339(instant, false, time, &len) != FEMU_CLOCK_OK) {
      out->failed = true;
      return;
    }
    femu_ps_attr_t fixed[] = {
        {femu_slice_from_cstr("x-goog-pubsub-subscription-name"), subscription},
        {femu_slice_from_cstr("x-goog-pubsub-message-id"), stored->message_id},
        {femu_slice_from_cstr("x-goog-pubsub-publish-time"), femu_slice_from_bytes((const uint8_t *)time, len)},
        {femu_slice_from_cstr("x-goog-pubsub-ordering-key"), stored->message.ordering_key}};
    size_t n = stored->message.ordering_key.len ? 4U : 3U;
    for (size_t i = 0; i < n + stored->message.attr_count; i++) {
      femu_ps_attr_t h = i < n ? fixed[i] : stored->message.attrs[i - n];
      femu_slice_t k = h.key;
      bool safe = k.len != 0;
      for (size_t j = 0; safe && j < k.len; j++) safe = femu_ps_header_byte(k.ptr[j], true);
      for (size_t j = 0; safe && j < h.value.len; j++) safe = femu_ps_header_byte(h.value.ptr[j], false);
      if (!safe) continue;
      if (i >= n && (name_is(k, "host") || name_is(k, "connection") || name_is(k, "content-length") ||
                     name_is(k, "transfer-encoding") || name_is(k, "content-type") || name_is(k, "expect") ||
                     name_is(k, "upgrade") || name_is(k, "authorization") || name_is(k, "cookie") ||
                     name_is(k, "proxy-authorization") || name_is(k, "proxy-authenticate") ||
                     name_is(k, "te") || name_is(k, "trailer") || name_is(k, "keep-alive") ||
                     name_is(k, "x-forwarded-for") || name_is(k, "x-forwarded-proto") ||
                     (k.len >= 10U && name_is(femu_slice_from_bytes(k.ptr, 10U), "x-fireemu-")) ||
                     (k.len >= 14U && name_is(femu_slice_from_bytes(k.ptr, 14U), "x-goog-pubsub-")))) continue;
      femu_ps_buf_str(out, "\r\n");
      femu_ps_buf_slice(out, k);
      femu_ps_buf_str(out, ": ");
      femu_ps_buf_slice(out, h.value);
    }
  }
  femu_ps_buf_str(out, mode >= 2U ? "\r\nContent-Type: application/octet-stream\r\nContent-Length: "
                                  : "\r\nContent-Type: application/json\r\nContent-Length: ");
  femu_ps_buf_u64(out, body.len);
  femu_ps_buf_str(out, "\r\nConnection: close\r\n\r\n");
  femu_ps_buf_slice(out, body);
}

/* --- The response --- */

/* The first CR LF (CR LF CR LF when `blank`) at or after `from`, SIZE_MAX when there is none. */
static size_t find(const uint8_t *bytes, size_t len, bool blank, size_t from) {
  size_t at = femu_ps_find_term(bytes, len, from, blank);
  return at < len ? at : SIZE_MAX;
}

/* The width of one Unicode whitespace character (Rust's `char::is_whitespace`) starting at `p`, or 0. */
/* For whitespace_at's contract: the width of the Unicode whitespace character `p[0..n)` starts with, or 0. */
#define FEMU_PS_WS_WIDTH(p, n) ((n >= 1 && (p[0] == 32 || (p[0] >= 9 && p[0] <= 13))) ? 1 : \
  ((n >= 2 && p[0] == 194 && (p[1] == 133 || p[1] == 160)) ? 2 : \
  ((n >= 3 && p[0] == 225 && p[1] == 154 && p[2] == 128) ? 3 : \
  ((n >= 3 && p[0] == 226 && p[1] == 128 && (p[2] <= 138 || p[2] == 168 || p[2] == 169 || p[2] == 175) && p[2] >= 128) ? 3 : \
  ((n >= 3 && p[0] == 226 && p[1] == 129 && p[2] == 159) ? 3 : \
  ((n >= 3 && p[0] == 227 && p[1] == 128 && p[2] == 128) ? 3 : 0))))))

static size_t whitespace_at(_array const uint8_t *p, size_t n)
  _requires(n <= p._length)
  _ensures(return == FEMU_PS_WS_WIDTH(p, n))
{
  if (n >= 1U && (p[0] == ' ' || (p[0] >= 0x09U && p[0] <= 0x0dU))) return 1U;
  if (n >= 2U && p[0] == 0xc2U && (p[1] == 0x85U || p[1] == 0xa0U)) return 2U;
  if (n >= 3U && p[0] == 0xe1U && p[1] == 0x9aU && p[2] == 0x80U) return 3U;
  if (n >= 3U && p[0] == 0xe2U && p[1] == 0x80U &&
      (p[2] <= 0x8aU || p[2] == 0xa8U || p[2] == 0xa9U || p[2] == 0xafU) && p[2] >= 0x80U) {
    return 3U;
  }
  if (n >= 3U && p[0] == 0xe2U && p[1] == 0x81U && p[2] == 0x9fU) return 3U;
  if (n >= 3U && p[0] == 0xe3U && p[1] == 0x80U && p[2] == 0x80U) return 3U;
  return 0U;
}

/* FEMU_PS_WS_WIDTH of `p[at..n)`. */
#define FEMU_PS_WS_WIDTH_AT(p, at, n) ((n - (at) >= 1 && (p[(at)] == 32 || (p[(at)] >= 9 && p[(at)] <= 13))) ? 1 : \
  ((n - (at) >= 2 && p[(at)] == 194 && (p[1 + (at)] == 133 || p[1 + (at)] == 160)) ? 2 : \
  ((n - (at) >= 3 && p[(at)] == 225 && p[1 + (at)] == 154 && p[2 + (at)] == 128) ? 3 : \
  ((n - (at) >= 3 && p[(at)] == 226 && p[1 + (at)] == 128 && \
    (p[2 + (at)] <= 138 || p[2 + (at)] == 168 || p[2 + (at)] == 169 || p[2 + (at)] == 175) && p[2 + (at)] >= 128) ? 3 : \
  ((n - (at) >= 3 && p[(at)] == 226 && p[1 + (at)] == 129 && p[2 + (at)] == 159) ? 3 : \
  ((n - (at) >= 3 && p[(at)] == 227 && p[1 + (at)] == 128 && p[2 + (at)] == 128) ? 3 : 0))))))

/* whitespace_at over `p[at..n)`. */
static size_t whitespace_from(_array const uint8_t *p, size_t at, size_t n)
  _requires(at <= n && n <= p._length)
  _ensures(return == FEMU_PS_WS_WIDTH_AT(p, at, n))
{
  size_t left = n - at;
  if (left >= 1U && (p[at] == ' ' || (p[at] >= 0x09U && p[at] <= 0x0dU))) return 1U;
  if (left >= 2U && p[at] == 0xc2U && (p[at + 1U] == 0x85U || p[at + 1U] == 0xa0U)) return 2U;
  if (left >= 3U && p[at] == 0xe1U && p[at + 1U] == 0x9aU && p[at + 2U] == 0x80U) return 3U;
  if (left >= 3U && p[at] == 0xe2U && p[at + 1U] == 0x80U &&
      (p[at + 2U] <= 0x8aU || p[at + 2U] == 0xa8U || p[at + 2U] == 0xa9U || p[at + 2U] == 0xafU) &&
      p[at + 2U] >= 0x80U) {
    return 3U;
  }
  if (left >= 3U && p[at] == 0xe2U && p[at + 1U] == 0x81U && p[at + 2U] == 0x9fU) return 3U;
  if (left >= 3U && p[at] == 0xe3U && p[at + 1U] == 0x80U && p[at + 2U] == 0x80U) return 3U;
  return 0U;
}

/* The width of the whitespace character that ends exactly at `end` and starts at or after `from` (the narrowest
 * that does), or 0. */
static size_t whitespace_before(_array const uint8_t *p, size_t from, size_t end)
  _requires(from <= end && end <= p._length)
  _ensures(return == ((end - from >= 1 && FEMU_PS_WS_WIDTH_AT(p, end - 1, end) == 1) ? 1 :
                      ((end - from >= 2 && FEMU_PS_WS_WIDTH_AT(p, end - 2, end) == 2) ? 2 :
                      ((end - from >= 3 && FEMU_PS_WS_WIDTH_AT(p, end - 3, end) == 3) ? 3 : 0))))
{
  if (end - from >= 1U && whitespace_from(p, end - 1U, end) == 1U) return 1U;
  if (end - from >= 2U && whitespace_from(p, end - 2U, end) == 2U) return 2U;
  if (end - from >= 3U && whitespace_from(p, end - 3U, end) == 3U) return 3U;
  return 0U;
}

/* `str::trim` (Unicode whitespace) of valid UTF-8. */
static femu_slice_t trim_unicode(femu_slice_t s) {
  size_t start = 0U, end = s.len;
  for (size_t w; start < end && (w = whitespace_at(s.ptr + start, end - start)) > 0U;) start += w;
  for (size_t w; end > start && (w = whitespace_before(s.ptr, start, end)) > 0U;) end -= w;
  return femu_slice_from_bytes(s.ptr + start, end - start);
}

/* `trim_ascii_ows`: spaces and tabs. */
static femu_slice_t trim_ows(femu_slice_t s) {
  size_t start = femu_ps_ows_start(s.ptr, s.len);
  size_t end = femu_ps_ows_end(s.ptr, s.len, start);
  return femu_slice_from_bytes(s.ptr + start, end - start);
}

static bool name_is(femu_slice_t name, const char *want) {
  return femu_ps_name_eq(name.ptr, name.len, (const uint8_t *)want, strlen(want));
}

/* `parse_status_line` (push.rs:191). */
static bool parse_status_line(femu_slice_t line, uint16_t *status, const char **why) {
  if (!femu_utf8_validate(line.ptr, line.len)) {
    *why = "push endpoint returned a non-UTF-8 status line";
    return false;
  }
  if (line.len < 9U || (memcmp(line.ptr, "HTTP/1.1 ", 9U) != 0 && memcmp(line.ptr, "HTTP/1.0 ", 9U) != 0)) {
    *why = "push endpoint returned an invalid HTTP status line";
    return false;
  }
  uint16_t code = 0U;
  if (!femu_ps_status_code(line.ptr + 9U, line.len - 9U, &code)) {
    *why = "push endpoint returned an invalid status";
    return false;
  }
  *status = code;
  return true;
}

/* `parse_content_length_and_chunked` (push.rs:249): the first line is the status line. */
static bool parse_framing(femu_slice_t headers, bool *has_length, uint64_t *length, bool *chunked, const char **why) {
  *has_length = false;
  *length = 0U;
  *chunked = false;
  size_t at = 0U;
  bool first = true;
  while (at < headers.len) {
    size_t crlf = find(headers.ptr, headers.len, false, at);
    size_t end = crlf == SIZE_MAX ? headers.len : crlf;
    femu_slice_t line = femu_slice_from_bytes(headers.ptr + at, end - at);
    size_t at_line = at;
    at = crlf == SIZE_MAX ? headers.len : crlf + 2U;
    if (first) {
      first = false;
      continue;
    }
    if (line.len == 0U) continue;
    size_t colon_at = femu_ps_find_byte(headers.ptr, at_line, end, ':');
    if (colon_at == end) {
      *why = "push endpoint returned a malformed HTTP header";
      return false;
    }
    const uint8_t *colon = headers.ptr + colon_at;
    femu_slice_t name = trim_ows(femu_slice_from_bytes(line.ptr, (size_t)(colon - line.ptr)));
    femu_slice_t value = trim_ows(femu_slice_from_bytes(colon + 1U, line.len - (size_t)(colon - line.ptr) - 1U));
    if (name_is(name, "content-length")) {
      uint64_t parsed = 0U;
      if (!femu_utf8_validate(value.ptr, value.len) || !parse_unsigned(value, 10U, UINT64_MAX, &parsed)) {
        *why = "push endpoint returned an invalid Content-Length";
        return false;
      }
      if (femu_ps_length_header(*has_length, *length, parsed) == 1U) {
        *why = "push endpoint returned conflicting Content-Length headers";
        return false;
      }
      *has_length = true;
      *length = parsed;
    } else if (name_is(name, "transfer-encoding")) {
      if (!femu_utf8_validate(value.ptr, value.len)) {
        *why = "push endpoint returned an invalid Transfer-Encoding";
        return false;
      }
      size_t from = 0U;
      while (from <= value.len) {
        const uint8_t *comma = (const uint8_t *)memchr(value.ptr + from, ',', value.len - from);
        size_t stop = comma != NULL ? (size_t)(comma - value.ptr) : value.len;
        if (name_is(trim_unicode(femu_slice_from_bytes(value.ptr + from, stop - from)), "chunked")) *chunked = true;
        from = stop + 1U;
      }
    }
  }
  return true;
}

enum {
  PUSH_HEADERS = 0,     /* the header block starting at `at` (round `round`) */
  PUSH_INFORMATIONAL,   /* a 1xx header block ended at `at`; `status` is its code */
  PUSH_LENGTH,          /* the body starts at `at`, `length` bytes long */
  PUSH_CLOSE,           /* the body runs to the close */
  PUSH_CHUNK_SIZE,      /* the chunk-size line starting at `at` (`read_chunked_body`, push.rs:324) */
  PUSH_CHUNK_DATA,      /* a chunk of `length` bytes and its CRLF start at `at` */
  PUSH_CHUNK_TRAILER,   /* the trailer after the last chunk starts at `at` */
};


/* The final response's headers in `block` (code `code`), its body from `at`. */
static femu_ps_push_response_t push_final_headers(femu_ps_push_cursor_t *c, femu_slice_t block, uint16_t code,
                                                  size_t at, const char **why) {
  bool has_length = false, chunked = false;
  uint64_t length = 0U;
  if (!parse_framing(block, &has_length, &length, &chunked, why)) return FEMU_PS_PUSH_RESPONSE_ERROR;
  c->status = code;
  /* 204 and 304 carry no body (RFC 9112): done without waiting for the close. */
  uint32_t mode = femu_ps_push_body_mode(code, chunked, has_length, length, FEMU_PS_PUSH_MAX_RESPONSE_BYTES);
  if (mode == 0U) return FEMU_PS_PUSH_RESPONSE_DONE;
  c->at = at;
  c->scan = at;
  if (mode == 1U) {
    c->phase = PUSH_CHUNK_SIZE;
  } else if (mode == 2U || mode == 3U) {
    if (mode == 3U) {
      *why = "push endpoint response is too large";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    }
    c->length = length;
    c->phase = PUSH_LENGTH;
  } else {
    c->phase = PUSH_CLOSE; /* close-delimited */
  }
  return FEMU_PS_PUSH_RESPONSE_MORE;
}

static femu_ps_push_response_t push_headers(femu_ps_push_cursor_t *c, const uint8_t *bytes, size_t len, bool eof,
                                            const char **why) {
  if (c->round > FEMU_PS_PUSH_MAX_INFORMATIONAL) {
    *why = "push endpoint sent too many informational responses";
    return FEMU_PS_PUSH_RESPONSE_ERROR;
  }
  size_t header_end = find(bytes, len, true, c->scan > c->at ? c->scan : c->at);
  if (header_end == SIZE_MAX) {
    c->scan = femu_ps_rescan_from(c->at, len, 4U);
    if (!eof) return FEMU_PS_PUSH_RESPONSE_MORE;
    *why = "push endpoint returned an incomplete HTTP response";
    return FEMU_PS_PUSH_RESPONSE_ERROR;
  }
  femu_slice_t block = femu_slice_from_bytes(bytes + c->at, header_end - c->at);
  size_t line_end = find(block.ptr, block.len, false, 0U);
  if (line_end == SIZE_MAX) line_end = block.len;
  uint16_t code = 0U;
  if (!parse_status_line(femu_slice_from_bytes(block.ptr, line_end), &code, why)) {
    return FEMU_PS_PUSH_RESPONSE_ERROR;
  }
  size_t at = header_end + 4U;
  if (code >= 100U && code < 200U) {
    c->phase = PUSH_INFORMATIONAL;
    c->status = code;
    c->at = at;
    return FEMU_PS_PUSH_RESPONSE_MORE;
  }
  return push_final_headers(c, block, code, at, why);
}

/* After a 1xx response: the end of the stream there, or the next header block. */
static femu_ps_push_response_t push_informational(femu_ps_push_cursor_t *c, size_t len, bool eof, uint16_t *status,
                                                  const char **why)
  _requires(c->round < 255)
  _ensures(c->at == _old(c->at) && c->status == _old(c->status) && c->length == _old(c->length))
  _ensures(_old(c->at) != len ==> (return == FEMU_PS_PUSH_RESPONSE_MORE && c->round == _old(c->round) + 1
                                   && c->scan == _old(c->at) && c->phase == PUSH_HEADERS
                                   && *status == _old(*status) && *why == _old(*why)))
  _ensures((_old(c->at) == len && !eof) ==> (return == FEMU_PS_PUSH_RESPONSE_MORE && c->round == _old(c->round)
                                             && c->scan == _old(c->scan) && c->phase == _old(c->phase)
                                             && *status == _old(*status) && *why == _old(*why)))
  _ensures((_old(c->at) == len && eof && _old(c->status) == 102) ==>
           (return == FEMU_PS_PUSH_RESPONSE_DONE && *status == 102 && *why == _old(*why)
            && c->round == _old(c->round) && c->scan == _old(c->scan) && c->phase == _old(c->phase)))
  _ensures((_old(c->at) == len && eof && _old(c->status) != 102) ==>
           (return == FEMU_PS_PUSH_RESPONSE_ERROR && *status == _old(*status)
            && c->round == _old(c->round) && c->scan == _old(c->scan) && c->phase == _old(c->phase)))
{
  switch (femu_ps_after_informational(c->at, len, eof, c->status)) {
    case 0U: return FEMU_PS_PUSH_RESPONSE_MORE;
    case 1U:
      *status = 102U;
      return FEMU_PS_PUSH_RESPONSE_DONE;
    case 2U:
      *why = "push endpoint closed after an informational response";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    default: break;
  }
  c->round++;
  c->scan = c->at;
  c->phase = PUSH_HEADERS;
  return FEMU_PS_PUSH_RESPONSE_MORE;
}

static femu_ps_push_response_t push_chunk_size(femu_ps_push_cursor_t *c, const uint8_t *bytes, size_t len, bool eof,
                                               const char **why) {
  size_t line_end = find(bytes, len, false, c->scan > c->at ? c->scan : c->at);
  if (line_end == SIZE_MAX) {
    c->scan = femu_ps_rescan_from(c->at, len, 2U);
    if (!eof) return FEMU_PS_PUSH_RESPONSE_MORE;
    *why = "push endpoint closed before completing chunked response";
    return FEMU_PS_PUSH_RESPONSE_ERROR;
  }
  femu_slice_t size_line = femu_slice_from_bytes(bytes + c->at, line_end - c->at);
  if (!femu_utf8_validate(size_line.ptr, size_line.len)) {
    *why = "push endpoint returned invalid chunk size";
    return FEMU_PS_PUSH_RESPONSE_ERROR;
  }
  const uint8_t *semi = (const uint8_t *)memchr(size_line.ptr, ';', size_line.len);
  femu_slice_t hex = trim_unicode(
      femu_slice_from_bytes(size_line.ptr, semi != NULL ? (size_t)(semi - size_line.ptr) : size_line.len));
  uint64_t size = 0U;
  if (!parse_unsigned(hex, 16U, UINT64_MAX, &size)) {
    *why = "push endpoint returned invalid chunk size";
    return FEMU_PS_PUSH_RESPONSE_ERROR;
  }
  c->at = line_end + 2U;
  c->scan = c->at;
  if (size == 0U) {
    c->phase = PUSH_CHUNK_TRAILER;
    return FEMU_PS_PUSH_RESPONSE_MORE;
  }
  if (size > UINT64_MAX - 2U) {
    *why = "push endpoint response is too large";
    return FEMU_PS_PUSH_RESPONSE_ERROR;
  }
  c->length = size;
  c->phase = PUSH_CHUNK_DATA;
  return FEMU_PS_PUSH_RESPONSE_MORE;
}

static femu_ps_push_response_t push_chunk_data(femu_ps_push_cursor_t *c, _array const uint8_t *bytes, size_t len,
                                               bool eof, const char **why)
  _requires(c->at <= len && len <= bytes._length && c->length <= 18446744073709551613ULL)
  _ensures(c->round == _old(c->round) && c->status == _old(c->status) && c->length == _old(c->length))
  _ensures((_specint)len - (_specint)_old(c->at) < (_specint)_old(c->length) + 2 ==>
           (return == (eof ? FEMU_PS_PUSH_RESPONSE_ERROR : FEMU_PS_PUSH_RESPONSE_MORE)
            && c->at == _old(c->at) && c->scan == _old(c->scan) && c->phase == _old(c->phase)
            && (!eof ==> *why == _old(*why))))
  _ensures(((_specint)len - (_specint)_old(c->at) >= (_specint)_old(c->length) + 2
            && !FEMU_PS_CRLF_AT(bytes, len, _old(c->at) + _old(c->length))) ==>
           (return == FEMU_PS_PUSH_RESPONSE_ERROR
            && c->at == _old(c->at) && c->scan == _old(c->scan) && c->phase == _old(c->phase)))
  _ensures(((_specint)len - (_specint)_old(c->at) >= (_specint)_old(c->length) + 2
            && FEMU_PS_CRLF_AT(bytes, len, _old(c->at) + _old(c->length))) ==>
           (return == FEMU_PS_PUSH_RESPONSE_MORE && c->at == _old(c->at) + (size_t)_old(c->length) + 2
            && c->scan == c->at && c->phase == PUSH_CHUNK_SIZE && *why == _old(*why)))
{
  switch (femu_ps_chunk_step(bytes, len, c->at, c->length, eof)) {
    case 0U: return FEMU_PS_PUSH_RESPONSE_MORE;
    case 1U:
      *why = "push endpoint closed before completing chunked response";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    case 2U:
      *why = "push endpoint returned malformed chunk framing";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    default: break;
  }
  c->at += (size_t)c->length + 2U;
  c->scan = c->at;
  c->phase = PUSH_CHUNK_SIZE;
  return FEMU_PS_PUSH_RESPONSE_MORE;
}

static femu_ps_push_response_t push_chunk_trailer(femu_ps_push_cursor_t *c, const uint8_t *bytes, size_t len,
                                                  bool eof, const char **why) {
  if (femu_ps_term_at(bytes, len, c->at, false)) return FEMU_PS_PUSH_RESPONSE_DONE;
  if (find(bytes, len, true, c->scan > c->at ? c->scan : c->at) != SIZE_MAX) return FEMU_PS_PUSH_RESPONSE_DONE;
  c->scan = femu_ps_rescan_from(c->at, len, 4U);
  if (!eof) return FEMU_PS_PUSH_RESPONSE_MORE;
  *why = "push endpoint closed before terminating chunked response";
  return FEMU_PS_PUSH_RESPONSE_ERROR;
}

femu_ps_push_response_t femu_ps_push_response_resume(femu_ps_push_cursor_t *cursor, const uint8_t *bytes, size_t len,
                                                     bool eof, uint16_t *status, const char **why) {
  for (;;) {
    femu_ps_push_cursor_t before = *cursor;
    femu_ps_push_response_t r = FEMU_PS_PUSH_RESPONSE_MORE;
    switch (cursor->phase) {
      case PUSH_HEADERS: r = push_headers(cursor, bytes, len, eof, why); break;
      case PUSH_INFORMATIONAL: r = push_informational(cursor, len, eof, status, why); break;
      case PUSH_LENGTH: {
        uint32_t step = femu_ps_length_step(cursor->at, len, cursor->length, eof);
        if (step == 1U) r = FEMU_PS_PUSH_RESPONSE_DONE;
        if (step == 2U) {
          *why = "push endpoint closed before completing response body";
          r = FEMU_PS_PUSH_RESPONSE_ERROR;
        }
        break;
      }
      case PUSH_CLOSE: r = eof ? FEMU_PS_PUSH_RESPONSE_DONE : FEMU_PS_PUSH_RESPONSE_MORE; break;
      case PUSH_CHUNK_SIZE: r = push_chunk_size(cursor, bytes, len, eof, why); break;
      case PUSH_CHUNK_DATA: r = push_chunk_data(cursor, bytes, len, eof, why); break;
      default: r = push_chunk_trailer(cursor, bytes, len, eof, why); break;
    }
    if (r == FEMU_PS_PUSH_RESPONSE_DONE && cursor->phase != PUSH_INFORMATIONAL) *status = cursor->status;
    if (r != FEMU_PS_PUSH_RESPONSE_MORE) return r;
    /* MORE: either more bytes are needed, or a step moved on and the next phase reads on. */
    if (cursor->phase == before.phase && cursor->at == before.at && cursor->round == before.round) return r;
  }
}

femu_ps_push_response_t femu_ps_push_response_read(const uint8_t *bytes, size_t len, bool eof, uint16_t *status,
                                                   const char **why) {
  femu_ps_push_cursor_t cursor = {0};
  return femu_ps_push_response_resume(&cursor, bytes, len, eof, status, why);
}
