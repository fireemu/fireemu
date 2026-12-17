#include "femu_ps_push.h"

#include <stdio.h>
#include <string.h>

#include "femu_clock.h"
#include "femu_ps_registry.h"

/* --- The endpoint --- */

static bool has_byte(femu_slice_t s, uint8_t b) { return s.len > 0U && memchr(s.ptr, b, s.len) != NULL; }

static bool slice_is(femu_slice_t s, const char *text) { return femu_slice_eq(s, femu_slice_from_cstr(text)); }

/* Rust's `str::parse` / `from_str_radix` for an unsigned type: an optional `+`, then at least one digit of the radix,
 * no overflow past `max`. */
static bool parse_unsigned(femu_slice_t text, unsigned radix, uint64_t max, uint64_t *out) {
  size_t i = 0U;
  if (text.len > 1U && text.ptr[0] == '+') i = 1U;
  if (i >= text.len) return false;
  uint64_t value = 0U;
  for (; i < text.len; i++) {
    uint8_t c = text.ptr[i];
    unsigned digit;
    if (c >= '0' && c <= '9') {
      digit = (unsigned)(c - '0');
    } else if (c >= 'a' && c <= 'z') {
      digit = (unsigned)(c - 'a') + 10U;
    } else if (c >= 'A' && c <= 'Z') {
      digit = (unsigned)(c - 'A') + 10U;
    } else {
      return false;
    }
    if (digit >= radix || value > (max - digit) / radix) return false;
    value = value * radix + digit;
  }
  *out = value;
  return true;
}

static bool parse_port(femu_slice_t text, uint16_t *port) {
  uint64_t value = 0U;
  if (!parse_unsigned(text, 10U, 65535U, &value)) return false;
  *port = (uint16_t)value;
  return true;
}

bool femu_ps_push_endpoint_parse(femu_slice_t value, femu_ps_push_endpoint_t *out, const char **why) {
  static const uint8_t k_root[1] = {'/'};
  memset(out, 0, sizeof(*out));
  if (value.len < 7U || memcmp(value.ptr, "http://", 7U) != 0) {
    *why = "push endpoint must use http://";
    return false;
  }
  femu_slice_t rest = femu_slice_from_bytes(value.ptr + 7U, value.len - 7U);
  if (rest.len == 0U || has_byte(rest, '\r') || has_byte(rest, '\n') || has_byte(rest, ' ') || has_byte(rest, '\t')) {
    *why = "push endpoint is malformed";
    return false;
  }
  const uint8_t *slash = (const uint8_t *)memchr(rest.ptr, '/', rest.len);
  femu_slice_t authority = slash != NULL ? femu_slice_from_bytes(rest.ptr, (size_t)(slash - rest.ptr)) : rest;
  femu_slice_t path = slash != NULL ? femu_slice_from_bytes(slash, rest.len - authority.len)
                                    : femu_slice_from_bytes(k_root, 1U);
  if (authority.len == 0U || has_byte(authority, '@') || has_byte(path, '#')) {
    *why = "push endpoint is malformed";
    return false;
  }
  femu_slice_t host;
  uint16_t port = 80U;
  if (authority.ptr[0] == '[') {
    femu_slice_t bracketed = femu_slice_from_bytes(authority.ptr + 1U, authority.len - 1U);
    const uint8_t *end = (const uint8_t *)memchr(bracketed.ptr, ']', bracketed.len);
    if (end == NULL) {
      *why = "push endpoint has an invalid IPv6 host";
      return false;
    }
    host = femu_slice_from_bytes(bracketed.ptr, (size_t)(end - bracketed.ptr));
    femu_slice_t suffix = femu_slice_from_bytes(end + 1U, bracketed.len - host.len - 1U);
    if (suffix.len > 0U &&
        (suffix.ptr[0] != ':' || !parse_port(femu_slice_from_bytes(suffix.ptr + 1U, suffix.len - 1U), &port))) {
      *why = "push endpoint has an invalid port";
      return false;
    }
  } else {
    size_t colon = authority.len;
    while (colon > 0U && authority.ptr[colon - 1U] != ':') colon--;
    if (colon > 0U) {
      host = femu_slice_from_bytes(authority.ptr, colon - 1U);
      if (has_byte(host, ':')) {
        *why = "IPv6 push endpoints must use brackets";
        return false;
      }
      if (!parse_port(femu_slice_from_bytes(authority.ptr + colon, authority.len - colon), &port)) {
        *why = "push endpoint has an invalid port";
        return false;
      }
    } else {
      host = authority;
    }
  }
  if (!slice_is(host, "127.0.0.1") && !slice_is(host, "localhost") && !slice_is(host, "::1")) {
    *why = "push endpoint must resolve to loopback";
    return false;
  }
  out->host = host;
  out->port = port;
  out->authority = authority;
  out->path = path;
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
  size_t i = 0U;
  while (i < value.len) {
    uint8_t c = value.ptr[i];
    uint32_t control = 0x100U; /* none */
    size_t width = 1U;
    if (c == '"') {
      femu_ps_buf_str(out, "\\\"");
    } else if (c == '\\') {
      femu_ps_buf_str(out, "\\\\");
    } else if (c == '\n') {
      femu_ps_buf_str(out, "\\n");
    } else if (c == '\r') {
      femu_ps_buf_str(out, "\\r");
    } else if (c == '\t') {
      femu_ps_buf_str(out, "\\t");
    } else if (c < 0x20U || c == 0x7fU) {
      control = c;
    } else if (c == 0xc2U && i + 1U < value.len && value.ptr[i + 1U] >= 0x80U && value.ptr[i + 1U] <= 0x9fU) {
      control = value.ptr[i + 1U];
      width = 2U;
    } else {
      femu_ps_buf_bytes(out, &c, 1U);
    }
    if (control != 0x100U) {
      char escaped[8];
      (void)snprintf(escaped, sizeof(escaped), "\\u%04x", (unsigned)control);
      femu_ps_buf_str(out, escaped);
    }
    i += width;
  }
}

/* Standard base64 with padding. */
static void base64_padded(femu_ps_buf_t *out, femu_slice_t data) {
  uint8_t quad[4];
  size_t i = 0U;
  for (; i + 3U <= data.len; i += 3U) {
    uint32_t v = ((uint32_t)data.ptr[i] << 16U) | ((uint32_t)data.ptr[i + 1U] << 8U) | data.ptr[i + 2U];
    for (int k = 0; k < 4; k++) quad[k] = femu_ps_base64_char((v >> (18U - 6U * (unsigned)k)) & 63U, false);
    femu_ps_buf_bytes(out, quad, 4U);
  }
  size_t left = data.len - i;
  if (left > 0U) {
    uint32_t v = (uint32_t)data.ptr[i] << 16U;
    if (left == 2U) v |= (uint32_t)data.ptr[i + 1U] << 8U;
    quad[0] = femu_ps_base64_char((v >> 18U) & 63U, false);
    quad[1] = femu_ps_base64_char((v >> 12U) & 63U, false);
    quad[2] = left == 2U ? femu_ps_base64_char((v >> 6U) & 63U, false) : (uint8_t)'=';
    quad[3] = '=';
    femu_ps_buf_bytes(out, quad, 4U);
  }
}

void femu_ps_push_body(femu_ps_buf_t *out, femu_slice_t subscription, const femu_ps_stored_t *stored,
                       uint32_t delivery_attempt, bool report_attempt) {
  femu_ps_buf_str(out, "{\"message\":{\"data\":\"");
  base64_padded(out, stored->message.data);
  femu_ps_buf_str(out, "\",\"messageId\":\"");
  json_escape(out, stored->message_id);
  femu_ps_buf_str(out, "\",\"publishTime\":\"");
  char time[FEMU_RFC3339_MAX_BYTES];
  size_t time_len = 0U;
  femu_i128_t instant = {stored->publish_nanos < 0 ? -1 : 0, (uint64_t)stored->publish_nanos};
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

void femu_ps_push_request(femu_ps_buf_t *out, const femu_ps_push_endpoint_t *endpoint, femu_slice_t body) {
  femu_ps_buf_str(out, "POST ");
  femu_ps_buf_slice(out, endpoint->path);
  femu_ps_buf_str(out, " HTTP/1.1\r\nHost: ");
  femu_ps_buf_slice(out, endpoint->authority);
  femu_ps_buf_str(out, "\r\nContent-Type: application/json\r\nContent-Length: ");
  femu_ps_buf_u64(out, body.len);
  femu_ps_buf_str(out, "\r\nConnection: close\r\n\r\n");
  femu_ps_buf_slice(out, body);
}

/* --- The response --- */

static size_t find(const uint8_t *bytes, size_t len, const char *needle, size_t from) {
  size_t n = strlen(needle);
  for (size_t i = from; i + n <= len; i++) {
    if (memcmp(bytes + i, needle, n) == 0) return i;
  }
  return SIZE_MAX;
}

/* The width of one Unicode whitespace character (Rust's `char::is_whitespace`) starting at `p`, or 0. */
static size_t whitespace_at(const uint8_t *p, size_t n) {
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

/* Whether a whitespace character of width `w` ends exactly at `end` (its first byte is a lead byte). */
static size_t whitespace_before(const uint8_t *p, size_t end) {
  for (size_t w = 1U; w <= 3U && w <= end; w++) {
    if (whitespace_at(p + end - w, w) == w) return w;
  }
  return 0U;
}

/* `str::trim` (Unicode whitespace) of valid UTF-8. */
static femu_slice_t trim_unicode(femu_slice_t s) {
  size_t start = 0U, end = s.len;
  for (size_t w; start < end && (w = whitespace_at(s.ptr + start, end - start)) > 0U;) start += w;
  for (size_t w; end > start && (w = whitespace_before(s.ptr + start, end - start)) > 0U;) end -= w;
  return femu_slice_from_bytes(s.ptr + start, end - start);
}

/* `trim_ascii_ows`: spaces and tabs. */
static femu_slice_t trim_ows(femu_slice_t s) {
  size_t start = 0U, end = s.len;
  while (start < end && (s.ptr[start] == ' ' || s.ptr[start] == '\t')) start++;
  while (end > start && (s.ptr[end - 1U] == ' ' || s.ptr[end - 1U] == '\t')) end--;
  return femu_slice_from_bytes(s.ptr + start, end - start);
}

static bool name_is(femu_slice_t name, const char *want) {
  size_t n = strlen(want);
  if (name.len != n) return false;
  for (size_t i = 0U; i < n; i++) {
    uint8_t c = name.ptr[i];
    if (c >= 'A' && c <= 'Z') c = (uint8_t)(c + 32U);
    if (c != (uint8_t)want[i]) return false;
  }
  return true;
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
  const uint8_t *rest = line.ptr + 9U;
  size_t n = line.len - 9U;
  if (n < 3U || rest[0] < '0' || rest[0] > '9' || rest[1] < '0' || rest[1] > '9' || rest[2] < '0' || rest[2] > '9' ||
      (n > 3U && rest[3] != ' ')) {
    *why = "push endpoint returned an invalid status";
    return false;
  }
  *status = (uint16_t)((rest[0] - '0') * 100 + (rest[1] - '0') * 10 + (rest[2] - '0'));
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
    size_t crlf = find(headers.ptr, headers.len, "\r\n", at);
    size_t end = crlf == SIZE_MAX ? headers.len : crlf;
    femu_slice_t line = femu_slice_from_bytes(headers.ptr + at, end - at);
    at = crlf == SIZE_MAX ? headers.len : crlf + 2U;
    if (first) {
      first = false;
      continue;
    }
    if (line.len == 0U) continue;
    const uint8_t *colon = (const uint8_t *)memchr(line.ptr, ':', line.len);
    if (colon == NULL) {
      *why = "push endpoint returned a malformed HTTP header";
      return false;
    }
    femu_slice_t name = trim_ows(femu_slice_from_bytes(line.ptr, (size_t)(colon - line.ptr)));
    femu_slice_t value = trim_ows(femu_slice_from_bytes(colon + 1U, line.len - (size_t)(colon - line.ptr) - 1U));
    if (name_is(name, "content-length")) {
      uint64_t parsed = 0U;
      if (!femu_utf8_validate(value.ptr, value.len) || !parse_unsigned(value, 10U, UINT64_MAX, &parsed)) {
        *why = "push endpoint returned an invalid Content-Length";
        return false;
      }
      if (*has_length && *length != parsed) {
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

/* `read_chunked_body` (push.rs:324) from `at`. */
static femu_ps_push_response_t read_chunked(const uint8_t *bytes, size_t len, size_t at, bool eof, const char **why) {
  for (;;) {
    size_t line_end = find(bytes, len, "\r\n", at);
    if (line_end == SIZE_MAX) {
      if (!eof) return FEMU_PS_PUSH_RESPONSE_MORE;
      *why = "push endpoint closed before completing chunked response";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    }
    femu_slice_t size_line = femu_slice_from_bytes(bytes + at, line_end - at);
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
    at = line_end + 2U;
    if (size == 0U) {
      if (len - at >= 2U && bytes[at] == '\r' && bytes[at + 1U] == '\n') return FEMU_PS_PUSH_RESPONSE_DONE;
      if (find(bytes, len, "\r\n\r\n", at) != SIZE_MAX) return FEMU_PS_PUSH_RESPONSE_DONE;
      if (!eof) return FEMU_PS_PUSH_RESPONSE_MORE;
      *why = "push endpoint closed before terminating chunked response";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    }
    if (size > UINT64_MAX - 2U) {
      *why = "push endpoint response is too large";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    }
    if ((uint64_t)(len - at) < size + 2U) {
      if (!eof) return FEMU_PS_PUSH_RESPONSE_MORE;
      *why = "push endpoint closed before completing chunked response";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    }
    if (bytes[at + size] != '\r' || bytes[at + size + 1U] != '\n') {
      *why = "push endpoint returned malformed chunk framing";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    }
    at += (size_t)size + 2U;
  }
}

femu_ps_push_response_t femu_ps_push_response_read(const uint8_t *bytes, size_t len, bool eof, uint16_t *status,
                                                   const char **why) {
  size_t at = 0U;
  for (unsigned round = 0U; round <= FEMU_PS_PUSH_MAX_INFORMATIONAL; round++) {
    size_t header_end = find(bytes, len, "\r\n\r\n", at);
    if (header_end == SIZE_MAX) {
      if (!eof) return FEMU_PS_PUSH_RESPONSE_MORE;
      *why = "push endpoint returned an incomplete HTTP response";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    }
    femu_slice_t block = femu_slice_from_bytes(bytes + at, header_end - at);
    size_t line_end = find(block.ptr, block.len, "\r\n", 0U);
    if (line_end == SIZE_MAX) line_end = block.len;
    uint16_t code = 0U;
    if (!parse_status_line(femu_slice_from_bytes(block.ptr, line_end), &code, why)) {
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    }
    at = header_end + 4U;
    if (code >= 100U && code < 200U) {
      if (at == len) {
        if (!eof) return FEMU_PS_PUSH_RESPONSE_MORE;
        if (code == 102U) {
          *status = 102U;
          return FEMU_PS_PUSH_RESPONSE_DONE;
        }
        *why = "push endpoint closed after an informational response";
        return FEMU_PS_PUSH_RESPONSE_ERROR;
      }
      continue;
    }
    bool has_length = false, chunked = false;
    uint64_t length = 0U;
    if (!parse_framing(block, &has_length, &length, &chunked, why)) return FEMU_PS_PUSH_RESPONSE_ERROR;
    *status = code;
    /* 204 and 304 carry no body (RFC 9112): done without waiting for the close. */
    if (code == 204U || code == 304U) return FEMU_PS_PUSH_RESPONSE_DONE;
    if (chunked) return read_chunked(bytes, len, at, eof, why);
    if (has_length) {
      if (length > FEMU_PS_PUSH_MAX_RESPONSE_BYTES) {
        *why = "push endpoint response is too large";
        return FEMU_PS_PUSH_RESPONSE_ERROR;
      }
      if ((uint64_t)(len - at) >= length) return FEMU_PS_PUSH_RESPONSE_DONE;
      if (!eof) return FEMU_PS_PUSH_RESPONSE_MORE;
      *why = "push endpoint closed before completing response body";
      return FEMU_PS_PUSH_RESPONSE_ERROR;
    }
    /* Close-delimited. */
    return eof ? FEMU_PS_PUSH_RESPONSE_DONE : FEMU_PS_PUSH_RESPONSE_MORE;
  }
  *why = "push endpoint sent too many informational responses";
  return FEMU_PS_PUSH_RESPONSE_ERROR;
}
