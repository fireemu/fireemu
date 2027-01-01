#ifndef FEMU_WIRE_H
#define FEMU_WIRE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_grpc_policy.h"
#include "femu_host_guard.h"
#include "femu_slice.h"
#include "pal.h"

/* Fireemu protocol size bounds (`control.rs`, `serve.rs`) */
#define FEMU_CONTROL_MAX_BODY_BYTES     (256U * 1024U)
#define FEMU_AUTH_MAX_BODY_BYTES        (16U * 1024U * 1024U)
#define FEMU_FIRESTORE_MAX_REQUEST_BYTES            (11U * 1024U * 1024U)
#define FEMU_FIRESTORE_ENTERPRISE_MAX_REQUEST_BYTES (18U * 1024U * 1024U)
#define FEMU_HTTP1_MAX_HEADER_BYTES     (32U * 1024U)
#define FEMU_HTTP1_MAX_HEADERS          256U /* Header fields of one request, over HTTP/1.1 or HTTP/2 */
#ifndef FEMU_REST_MAX_SEGMENTS
#define FEMU_REST_MAX_SEGMENTS          216U /* Up to prefix + 100 (col, doc) pairs */
#endif

/* HTTP/2 RFC 9113 frame types & flags */
#define FEMU_H2_FRAME_DATA          0x00U
#define FEMU_H2_FRAME_HEADERS       0x01U
#define FEMU_H2_FRAME_PRIORITY      0x02U
#define FEMU_H2_FRAME_RST_STREAM    0x03U
#define FEMU_H2_FRAME_SETTINGS      0x04U
#define FEMU_H2_FRAME_PUSH_PROMISE  0x05U
#define FEMU_H2_FRAME_PING          0x06U
#define FEMU_H2_FRAME_GOAWAY        0x07U
#define FEMU_H2_FRAME_WINDOW_UPDATE 0x08U
#define FEMU_H2_FRAME_CONTINUATION  0x09U

#define FEMU_H2_FLAG_END_STREAM     0x01U
#define FEMU_H2_FLAG_ACK            0x01U /* On SETTINGS and PING */
#define FEMU_H2_FLAG_END_HEADERS    0x04U
#define FEMU_H2_FLAG_PADDED         0x08U
#define FEMU_H2_FLAG_PRIORITY       0x20U

/* HTTP/2 RFC 9113 error codes */
#define FEMU_H2_NO_ERROR            0x00U
#define FEMU_H2_PROTOCOL_ERROR      0x01U
#define FEMU_H2_INTERNAL_ERROR      0x02U
#define FEMU_H2_FLOW_CONTROL_ERROR  0x03U
#define FEMU_H2_SETTINGS_TIMEOUT    0x04U
#define FEMU_H2_STREAM_CLOSED       0x05U
#define FEMU_H2_FRAME_SIZE_ERROR    0x06U
#define FEMU_H2_REFUSED_STREAM      0x07U
#define FEMU_H2_CANCEL              0x08U
#define FEMU_H2_COMPRESSION_ERROR   0x09U

/* Canonical gRPC status codes (`google.rpc.Code`) */
#define FEMU_GRPC_OK                  0U
#define FEMU_GRPC_CANCELLED           1U
#define FEMU_GRPC_INVALID_ARGUMENT    3U
#define FEMU_GRPC_NOT_FOUND           5U
#define FEMU_GRPC_ALREADY_EXISTS      6U
#define FEMU_GRPC_PERMISSION_DENIED   7U
#define FEMU_GRPC_RESOURCE_EXHAUSTED  8U
#define FEMU_GRPC_FAILED_PRECONDITION 9U
#define FEMU_GRPC_ABORTED             10U
#define FEMU_GRPC_OUT_OF_RANGE        11U
#define FEMU_GRPC_UNIMPLEMENTED       12U
#define FEMU_GRPC_INTERNAL            13U
#define FEMU_GRPC_UNAVAILABLE         14U
#define FEMU_GRPC_UNAUTHENTICATED     16U

typedef enum {
  FEMU_WIRE_OK = 0,
  FEMU_WIRE_NEED_MORE,
  FEMU_WIRE_ERR_OOM,
  FEMU_WIRE_ERR_INVALID_INPUT,
  FEMU_WIRE_ERR_CONTROL_CHAR,
  FEMU_WIRE_ERR_BAD_REQUEST,
  FEMU_WIRE_ERR_HEADER_TOO_LARGE,
  FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE,
  FEMU_WIRE_ERR_SMUGGLING_HEADERS,
  FEMU_WIRE_ERR_HOST_FORBIDDEN,
  FEMU_WIRE_ERR_PERCENT_ENCODING,
  FEMU_WIRE_ERR_ENCODED_SLASH,
  FEMU_WIRE_ERR_INVALID_UTF8,
  FEMU_WIRE_ERR_H2_PREFACE,
  FEMU_WIRE_ERR_H2_PROTOCOL,
  FEMU_WIRE_ERR_H2_FRAME_SIZE,
  FEMU_WIRE_ERR_HPACK,
  FEMU_WIRE_ERR_GRPC_COMPRESSED_UNIMPL,
  FEMU_WIRE_ERR_GRPC_BAD_FLAG,
  FEMU_WIRE_ERR_UNSUPPORTED_CODING,
  FEMU_WIRE_ERR_ENCODING, FEMU_WIRE_ERR_INFLATED_LIMIT, FEMU_WIRE_ERR_GZIP
} femu_wire_err_t;

/* Map a rejected request head to hyper's empty response after handling service-specific errors. */
uint16_t femu_http1_parse_error_status(femu_wire_err_t error, femu_slice_t input, const char **reason);
/* Whether the request line at the start of `buf` holds a request target longer than `limit`, so that a head the parser
 * refused as too large can be told apart by its target. The target runs from the first space to the next space or CR, or
 * to the end of `buf` when neither has arrived. */
bool femu_http1_target_over(_array const uint8_t *buf, size_t len, size_t limit)
  _requires(buf._length == len)
  _ensures(return ==> (_specint)limit + 1 < (_specint)len);
/* RFC 9110 section 7.2 and RFC 3986 section 3.2.2: whether a Host field value is `uri-host [ ":" port ]`. A value
 * that is not is answered 400 (RFC 9112 section 3.2); one that is goes on to the Host policy, which may answer 403. */
bool femu_http1_host_syntax_ok(femu_slice_t value);

typedef enum {
  FEMU_CONN_PROTO_NEED_MORE = 0,
  FEMU_CONN_PROTO_H2C,
  FEMU_CONN_PROTO_HTTP1,
  FEMU_CONN_PROTO_INVALID
} femu_conn_proto_t;

typedef struct {
  femu_slice_t name;
  femu_slice_t value;
} femu_http_header_t;

typedef struct {
  femu_slice_t method;
  femu_slice_t target;      /* Raw path + optional `?query` */
  femu_slice_t path_raw;    /* Raw path before `?` */
  femu_slice_t query_raw;   /* Raw query after `?` (empty if no `?`) */
  uint8_t http_minor;       /* 0 for HTTP/1.0, 1 for HTTP/1.1 */
  bool keep_alive;
  bool expects_100_continue;/* Set when complete headers pass checks & carry `Expect: 100-continue` */
  bool headers_complete;    /* The header block is in and passed every header check; the body may still be missing */
  size_t header_count;
  femu_http_header_t headers[FEMU_HTTP1_MAX_HEADERS];
  femu_slice_t body;
  size_t consumed_bytes;    /* Total bytes consumed from connection buffer */
  bool body_chunked;        /* Chunked framing was declared. Decode `body` only after a successful parse. */
  size_t chunked_decoded_len; /* Received payload bytes, including partial chunks on NEED_MORE. */
} femu_http1_req_t;

/* Caller-owned bytes for the one origin-form the parser builds instead of borrowing it from the input: an absolute-form
 * target with an empty path and a query (`http://host?q`), routed as `/?q` (RFC 9112 section 3.2.2). The request's
 * `target` and `path_raw` then point into `bytes`, so these bytes must outlive the request, and every copy of it, as
 * the input buffer does; the request itself holds no pointer into itself and copies freely. */
typedef struct {
  uint8_t *bytes;
  size_t cap;
  size_t needed; /* Set by each parse: the bytes that request needed here (0 when it borrowed from the input). */
} femu_http1_origin_t;

typedef struct {
  size_t segment_count;
  femu_slice_t segments[FEMU_REST_MAX_SEGMENTS]; /* Percent-decoded UTF-8 segments */
  femu_slice_t custom_method;                    /* Raw `:method` suffix (empty if none) */
} femu_rest_path_t;

typedef struct {
  femu_slice_t method;       /* `:method` (e.g., `"POST"`) */
  femu_slice_t scheme;       /* `:scheme` */
  femu_slice_t path;         /* `:path` (e.g., `"/google.firestore.v1.Firestore/GetDocument"`) */
  femu_slice_t authority;    /* `:authority` */
  femu_slice_t content_type; /* `content-type` */
  femu_slice_t te;           /* `te` */
  femu_slice_t grpc_encoding; /* First grpc-encoding field; also in `extras`. */
  size_t grpc_encoding_count; /* Number of `grpc-encoding` fields */
  femu_slice_t authorization;/* `authorization` */
  size_t origin_count;       /* Number of `origin` fields, every one counted (an empty value included) */
  femu_slice_t origin;       /* An `origin` value (the only one when `origin_count == 1`) */
  bool has_content_length;
  uint64_t content_length;
  size_t extra_count;
  femu_http_header_t extras[FEMU_HTTP1_MAX_HEADERS]; /* Every regular field without a member above */
} femu_h2_req_headers_t;

typedef struct {
  uint32_t length;
  uint8_t type;
  uint8_t flags;
  uint32_t stream_id;
} femu_h2_frame_hdr_t;

/* Connection-persistent RFC 7541 §4 HPACK dynamic table (`32 + name.len + val.len` byte eviction) */
#define FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES 4096U
#define FEMU_HPACK_MAX_ENTRIES             128U

typedef struct {
  uint16_t off;
  uint16_t name_len;
  uint16_t val_len;
} femu_hpack_entry_t;

typedef struct {
  uint32_t protocol_max_bytes; /* Negotiated ceiling (`<= 4096`) */
  uint32_t max_bytes;          /* Current active limit updated by `001xxxxx` */
  uint32_t used_bytes;         /* Sum of `(32 + name_len + val_len)` across `[0..count)` */
  uint32_t count;              /* Not size_t, whose width `pal --portable` leaves open: its struct layout proof fails */
  uint32_t head;               /* Slot of the newest entry. Entry `i` is `entries[(head + i) % FEMU_HPACK_MAX_ENTRIES]` */
  uint32_t write_off;
  uint8_t storage[FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES];
  femu_hpack_entry_t entries[FEMU_HPACK_MAX_ENTRIES];
} femu_hpack_table_t;

static inline uint32_t hpack_storage_advance(uint32_t off, uint32_t len)
  _requires(off < 4096 && len <= 4096)
  _ensures(return < 4096 && return == (off + len) % 4096)
{
  uint32_t end = off + len;
  return end >= 4096U ? end - 4096U : end;
}

static inline uint32_t hpack_storage_span(uint32_t off, uint32_t len)
  _requires(off < 4096 && len <= 4096)
  _ensures(return == (len <= 4096 - off ? len : 4096 - off))
  _ensures(return <= len && off + return <= 4096)
{
  uint32_t room = 4096U - off;
  return len <= room ? len : room;
}

/* --- C-with-PAL Verified Input Canonicalization & Wire Header Kernels --- */

/* Strict ASCII control / NUL detector (`0x00..0x1F` or `0x7F`, `50-input-canonicalization.md`) */
bool femu_wire_has_strict_ctl(_array const uint8_t *buf, size_t len)
  _requires(buf._length == len)
  _ensures(!return == _forall(size_t k, k < len ==> (buf[k] >= 32 && buf[k] != 127)));

/* HTTP header field-value control detector: rejects `0x00..0x1F` (except HTAB `0x09`) and `0x7F` */
bool femu_wire_has_header_ctl(_array const uint8_t *buf, size_t len)
  _requires(buf._length == len)
  _ensures(!return == _forall(size_t k, k < len ==> ((buf[k] >= 32 || buf[k] == 9) && buf[k] != 127)));

/* Exact 24-byte HTTP/2 client connection preface check (`"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`) */
bool femu_wire_is_h2_preface24(_array const uint8_t *buf, size_t len)
  _requires(buf._length == len)
  _ensures(len < 24 ==> !return);

/* Write a 9-byte RFC 9113 HTTP/2 frame header with bit 31 of `stream_id` cleared */
void femu_h2_write_frame_header(_array uint8_t *out,
                                uint32_t len24,
                                uint8_t ftype,
                                uint8_t flags,
                                uint32_t stream_id31)
  _requires(out._length == 9 && len24 <= 16777215U && stream_id31 <= 2147483647U)
  _ensures(out[0] == len24 / 65536 && out[1] == len24 / 256 % 256 && out[2] == len24 % 256)
  _ensures(out[3] == ftype && out[4] == flags)
  _ensures(out[5] == stream_id31 / 16777216 && out[6] == stream_id31 / 65536 % 256)
  _ensures(out[7] == stream_id31 / 256 % 256 && out[8] == stream_id31 % 256);

/* Write a 5-byte gRPC length-prefixed message header */
void femu_grpc_write_frame_header(_array uint8_t *out, uint8_t compressed, uint32_t msg_len)
  _requires(out._length == 5 && compressed <= 1U)
  _ensures(out[0] == compressed)
  _ensures(out[1] == (msg_len / 16777216) % 256)
  _ensures(out[2] == (msg_len / 65536) % 256)
  _ensures(out[3] == (msg_len / 256) % 256)
  _ensures(out[4] == msg_len % 256);

/* --- Connection Preface Sniffer, Host Guard, HTTP/1.1, REST Path, & gRPC/h2c APIs --- */

/* Auto-detect prior-knowledge `h2c` vs HTTP/1.x on the multiplexed Firestore port */
femu_conn_proto_t femu_wire_sniff_connection_proto(femu_slice_t buf);

/* Fireemu DNS-rebinding `Host` guard (`host_guard.rs` exact parity):
 * skipped when `is_http2 == true`; rejects > 1 `Host` header, > 253B, or non-local hostnames. */
bool femu_host_guard_admits(bool is_http2,
                            const femu_slice_t *host_headers,
                            size_t host_count,
                            bool allow_single_label);

/* Fireemu browser `Origin` loopback check (`fireemu_core_session::loopback::origin_is_local`):
 * admits `http(s)://<loopback-authority>[/]` (`localhost`, `127.0.0.0/8`, `[::1]`, optional `:port`). */
bool femu_origin_is_loopback(femu_slice_t origin);

/* Zero-copy HTTP/1.1 request parser with `Host` guard and smuggling / body-size checks */
femu_wire_err_t femu_http1_parse_request(femu_slice_t buf,
                                         size_t max_body_bytes,
                                         bool allow_single_label_host,
                                         femu_http1_req_t *out_req);

/* As `femu_http1_parse_request`, and when `accept_chunked` a request whose only body framing is a lone
 * `Transfer-Encoding: chunked` (no `Content-Length`, HTTP/1.1) is taken instead of refused. Its framing is validated
 * in full, the decoded size is held to `max_body_bytes`, and `body` is left as the raw framing with `body_chunked`
 * set. Unsupported codings before final chunked return FEMU_WIRE_ERR_UNSUPPORTED_CODING. */
femu_wire_err_t femu_http1_parse_request_ex(femu_slice_t buf,
                                            size_t max_body_bytes,
                                            bool allow_single_label_host,
                                            bool accept_chunked,
                                            femu_http1_req_t *out_req);

/* As `femu_http1_parse_request_ex`, using a full `femu_host_policy_t` (`network.allowedHosts` +
 * `network.allowNonLoopbackHosts`). When `policy == NULL`, only default names/IPs are admitted. A target that needs
 * its origin-form built (see `femu_http1_origin_t`) is written to `origin`; when `origin` is NULL or smaller than
 * `origin->needed`, the parse returns FEMU_WIRE_ERR_OOM, and the caller may grow `origin` and parse again. The other
 * two entry points pass no `origin`, so they answer such a target FEMU_WIRE_ERR_OOM; the listeners use this one. */
femu_wire_err_t femu_http1_parse_request_with_policy(femu_slice_t buf,
                                                     size_t max_body_bytes,
                                                     const femu_host_policy_t *host_policy,
                                                     bool accept_chunked,
                                                     femu_http1_origin_t *origin,
                                                     femu_http1_req_t *out_req);

/* Where the walk of a chunked body stopped when the last parse of a connection's input answered FEMU_WIRE_NEED_MORE.
 * The next parse of the same input, grown at its end, takes the walk up there instead of walking every chunk again: a
 * body of many small chunks read in small pieces would otherwise take time quadratic in its length. Start it zeroed;
 * the parser keeps it, and every answer but FEMU_WIRE_NEED_MORE clears it. Between two parses with the same resume the
 * caller only appends to the input, or zeroes the resume first. */
typedef struct {
  const uint8_t *input; /* The input's first byte then; NULL when there is nothing to take up. */
  size_t seen;          /* The input's length then: the walk is taken up only for an input at least as long. */
  size_t body_at;       /* Where the chunked body began in the input. */
  size_t max_body;      /* The body limit then. */
  size_t line;          /* Offset in the body of the chunk-size line the walk is taken up at. */
  size_t decoded;       /* Payload bytes of the chunks before that line. */
} femu_http1_chunk_resume_t;

/* As `femu_http1_parse_request_with_policy`, taking up a chunked body's walk where `resume` (NULL: none) says. */
femu_wire_err_t femu_http1_parse_request_resumable(femu_slice_t buf,
                                                   size_t max_body_bytes,
                                                   const femu_host_policy_t *host_policy,
                                                   bool accept_chunked,
                                                   femu_http1_origin_t *origin,
                                                   femu_http1_chunk_resume_t *resume,
                                                   femu_http1_req_t *out_req);

/* Decode chunked framing that `femu_http1_parse_request_ex` accepted into `dst` (at least `chunked_decoded_len`
 * bytes; may be `raw.ptr` itself to decode in place). Returns the decoded length, 0 for framing that does not
 * validate. */
size_t femu_http1_dechunk(femu_slice_t raw, uint8_t *dst);

/* Lookup first header matching `lower_name` case-insensitively */
bool femu_http1_get_header(const femu_http1_req_t *req,
                           const char *lower_name,
                           femu_slice_t *out_val);

/* Format an HTTP/1.1 response into `arena` */
bool femu_http1_format_response(femu_arena_t *arena,
                                uint16_t status_code,
                                const char *reason_phrase,
                                const char *content_type,
                                const femu_http_header_t *extra_headers,
                                size_t extra_count,
                                femu_slice_t body,
                                bool keep_alive,
                                femu_slice_t *out_wire);

/* Format the header section only, retaining the full Content-Length. */
bool femu_http1_format_response_head(femu_arena_t *arena,
                                uint16_t status_code,
                                const char *reason_phrase,
                                const char *content_type,
                                const femu_http_header_t *extra_headers,
                                size_t extra_count,
                                size_t body_len,
                                bool keep_alive,
                                femu_slice_t *out_wire);

/* Split raw URL path on `:customMethod` BEFORE percent-decoding segments (`rest/mod.rs:597-669`) */
femu_wire_err_t femu_rest_split_and_decode_path_into(femu_slice_t raw_path,
                                                     uint8_t *dec_slab,
                                                     size_t slab_cap,
                                                     femu_rest_path_t *out_path);

femu_wire_err_t femu_rest_split_and_decode_path(femu_slice_t raw_path,
                                                femu_arena_t *arena,
                                                femu_rest_path_t *out_path);

/* Pulse-backed 9-byte HTTP/2 frame header & 5-byte gRPC message header decoders */
femu_wire_err_t femu_h2_parse_frame_header(femu_slice_t buf, femu_h2_frame_hdr_t *out_hdr);

femu_wire_err_t femu_grpc_frame(femu_slice_t buf, uint8_t encoding, uint32_t *wire);

/* Returns wire bytes consumed and a borrowed or arena-owned payload. Gzip requires a non-NULL arena. */
femu_wire_err_t femu_grpc_decode(femu_slice_t buf, uint8_t encoding, femu_arena_t *arena,
                                 femu_slice_t *out, size_t *consumed);

femu_wire_err_t femu_grpc_parse_message(femu_slice_t buf,
                                        femu_slice_t *out_payload,
                                        size_t *out_consumed);

/* Percent-encode `grpc-message` trailer (`production_status.rs:476-502` exact parity) */
bool femu_grpc_percent_encode_message(femu_slice_t msg,
                                      femu_arena_t *arena,
                                      femu_slice_t *out_encoded);

/* Decode an HPACK request header block (RFC 7541 static + connection dynamic table + Huffman) */
void femu_hpack_table_init(femu_hpack_table_t *tbl, uint32_t protocol_max_bytes)
  _ensures(tbl->protocol_max_bytes == (protocol_max_bytes > FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES ? FEMU_HPACK_DEFAULT_MAX_TABLE_BYTES : protocol_max_bytes))
  _ensures(tbl->max_bytes == tbl->protocol_max_bytes && tbl->used_bytes == 0 && tbl->count == 0 && tbl->head == 0 && tbl->write_off == 0);

/* Decode every field of an HPACK block (RFC 7541) against the connection table `dyn`, calling `sink` with each
 * name and value in order. A field the sink refuses sets `*out_rejected`; decoding still runs to the end so `dyn`
 * stays synchronized, and no later field reaches the sink. Slices passed to the sink live in `arena` only when
 * `retain_fields` is set and no field was refused. HPACK errors return FEMU_WIRE_ERR_HPACK. */
typedef bool (*femu_hpack_field_fn)(void *ctx, femu_slice_t name, femu_slice_t value);
femu_wire_err_t femu_hpack_decode_fields(femu_slice_t block,
                                         femu_hpack_table_t *dyn,
                                         femu_arena_t *arena,
                                         bool retain_fields,
                                         femu_hpack_field_fn sink,
                                         void *ctx,
                                         bool *out_rejected);

/* A request of more than FEMU_HTTP1_MAX_HEADERS fields returns FEMU_WIRE_ERR_HEADER_TOO_LARGE: no field is dropped. As in
 * HTTP/1.1 the count includes the host, here `:authority`. The block is decoded to its end, so `opt_dyn` stays in step. */
femu_wire_err_t femu_hpack_decode_request_headers_ex(femu_slice_t block,
                                                     femu_hpack_table_t *opt_dyn,
                                                     femu_arena_t *arena,
                                                     femu_h2_req_headers_t *out_headers);

femu_wire_err_t femu_hpack_decode_request_headers(femu_slice_t block,
                                                  femu_arena_t *arena,
                                                  femu_h2_req_headers_t *out_headers);

/* Decode an HTTP/2 request trailer block (`RFC 9113 §8.1`), keeping `opt_dyn` synchronized
 * and rejecting `:pseudo`, uppercase, or connection-specific headers with `FEMU_WIRE_ERR_H2_PROTOCOL`. */
femu_wire_err_t femu_hpack_decode_request_trailers(femu_slice_t block,
                                                   femu_hpack_table_t *opt_dyn,
                                                   femu_arena_t *arena);

/* A zero result refuses a trailers encoding that exceeds its count or capacity limit. */
uint32_t femu_grpc_unary_metadata_cap(uint64_t message_len, uint64_t header_count, bool has_body)
  _ensures(return != 0 ==> return == 160 + message_len)
  _ensures(return != 0 ==> message_len <= 16000 && header_count <= 2)
  _ensures(return != 0 ==> !has_body || header_count == 0)
  _ensures(message_len <= 16000 && header_count <= 2 && (!has_body || header_count == 0) ==> return != 0);

uint32_t femu_grpc_unary_add_metadata(uint32_t cap, uint64_t name_len, uint64_t value_len)
  _ensures(return != 0 ==> name_len <= 64 && value_len <= 8192)
  _ensures(return != 0 ==> return == cap + 7 + name_len + value_len && return <= 16384)
  _ensures(cap > 0 && name_len <= 64 && value_len <= 8192 && cap + 7 + name_len + value_len <= 16384 ==> return != 0);

/* Direct Firestore read_time nanoseconds: 0 is valid, 1 out of range, 2 sub-microsecond. */
uint32_t femu_grpc_read_nanos_class(uint32_t nanos)
  _ensures(nanos >= 1000000000 ==> return == 1)
  _ensures(nanos < 1000000000 && nanos % 1000 != 0 ==> return == 2)
  _ensures(nanos < 1000000000 && nanos % 1000 == 0 ==> return == 0);

/* Encode unary gRPC HTTP/2 response frames (`HEADERS` + optional `DATA` + `TRAILERS`, or Trailers-Only) */
bool femu_grpc_encode_unary_response(femu_arena_t *arena,
                                     uint32_t stream_id,
                                     uint32_t grpc_status,
                                     femu_slice_t grpc_message,
                                     const femu_slice_t *opt_pb_body,
                                     femu_slice_t *out_frames);

/* Trailers-only failure with up to two bounded metadata fields. */
bool femu_grpc_encode_unary_refusal(femu_arena_t *arena, uint32_t stream_id, uint32_t grpc_status,
                                    femu_slice_t grpc_message, const femu_http_header_t *headers, size_t header_count,
                                    femu_slice_t *out_frames);

/* Encode split gRPC HTTP/2 response frames (`HEADERS` and `TRAILERS` independently of flow-controlled `DATA`) */
/* A plain HTTP/2 answer that ends the stream: `HEADERS` with `:status <status>` (three digits) and, when `body` is not
 * empty, one `DATA` frame carrying it. Used for refusals decided before any call runs. */
bool femu_h2_encode_status_response(femu_arena_t *arena,
                                    uint32_t stream_id,
                                    uint16_t status,
                                    femu_slice_t body,
                                    femu_slice_t *out_frames);

bool femu_grpc_encode_response_headers(femu_arena_t *arena,
                                       uint32_t stream_id,
                                       femu_slice_t *out_frame);

bool femu_grpc_encode_response_headers_with_metadata(femu_arena_t *arena,
                                                     uint32_t stream_id,
                                                     const femu_http_header_t *headers,
                                                     size_t header_count,
                                                     femu_slice_t *out_frame);

bool femu_grpc_encode_response_trailers(femu_arena_t *arena,
                                        uint32_t stream_id,
                                        uint32_t grpc_status,
                                        femu_slice_t grpc_message,
                                        femu_slice_t *out_frame);

bool femu_grpc_encode_response_trailers_with_metadata(femu_arena_t *arena,
                                        uint32_t stream_id,
                                        uint32_t grpc_status,
                                        femu_slice_t grpc_message,
                                        const femu_http_header_t *headers,
                                        size_t header_count,
                                        femu_slice_t *out_frame);

#endif
