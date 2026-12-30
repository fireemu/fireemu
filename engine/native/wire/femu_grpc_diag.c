#include "femu_grpc_diag.h"
#include "FemuWireSpec.h"
#include <stdio.h>
#include <string.h>

/* tonic consumes the header immediately. EOF with zero remaining bytes is a clean stream
 * end even when the last header declared a nonempty body (codec/decode.rs). */
static inline uint32_t femu_grpc_end_class(uint64_t buffered, uint64_t completed)
  _ensures(buffered > 0 ==> return == 2)
  _ensures(buffered == 0 && completed == 0 ==> return == 1)
  _ensures(buffered == 0 && completed > 0 ==> return == 0)
{
  if (buffered != 0U) return 2U;
  return completed == 0U ? 1U : 0U;
}

bool femu_grpc_encoding_valid(_array const uint8_t *buf, size_t len, size_t capacity)
  _requires(buf._length == len)
  _ensures(return ==> len < capacity)
  _ensures((len == 0 && capacity > 0) ==> return)
{
  if (len >= capacity) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && buf._length == len && len < capacity)
  {
    uint8_t b = buf[i];
    if (b < 32U || b > 126U) return false;
    ++i;
  }
  return true;
}

bool femu_grpc_tonic_escape(uint8_t b)
{
  return b <= 32U || b > 126U || b == '"' || b == '#' || b == '%' || b == '<' ||
         b == '>' || b == '`' || b == '?' || b == '{' || b == '}';
}

static inline uint8_t grpc_header_bytes(size_t len)
  _ensures(return == (len < 5 ? len : 5))
{
  return len < 5U ? (uint8_t)len : 5U;
}

/* Why a body stopped at a frame that did not parse (`err` is not `FEMU_WIRE_OK`), as a `femu_grpc_cause_t`: a
 * declared length past the limit, the compressed flag, another flag, more to come before the end of the stream, or
 * at the end the class `femu_grpc_end_class` gave (2 a cut frame, 1 no frame at all, 0 complete). */
static uint32_t grpc_failure_cause(femu_wire_err_t err, bool eof, uint32_t end)
  _ensures(return == (err == 7 ? 5 : (err == 17 ? 3 : (err == 18 ? 4 : (!eof ? 1 : (end == 2 ? 7 : (end == 1 ? 6 : 0)))))))
{
  if (err == FEMU_WIRE_ERR_PAYLOAD_TOO_LARGE) return FEMU_GRPC_DIAG_LIMIT;
  if (err == FEMU_WIRE_ERR_GRPC_COMPRESSED_UNIMPL) return FEMU_GRPC_DIAG_COMPRESSED;
  if (err == FEMU_WIRE_ERR_GRPC_BAD_FLAG) return FEMU_GRPC_DIAG_FLAG;
  if (!eof) return FEMU_GRPC_DIAG_PENDING;
  if (end == 2U) return FEMU_GRPC_DIAG_EOF;
  if (end == 1U) return FEMU_GRPC_DIAG_MISSING;
  return FEMU_GRPC_DIAG_COMPLETE;
}

/* The gRPC status code of a cause: OK when complete, UNIMPLEMENTED for an encoding, OUT_OF_RANGE past the limit,
 * INTERNAL for the rest. */
static uint32_t grpc_raw_code(femu_grpc_cause_t cause)
  _ensures(return == (cause == 0 ? 0 : (cause == 2 ? 12 : (cause == 5 ? 11 : 13))))
{
  if (cause == FEMU_GRPC_DIAG_COMPLETE) return FEMU_GRPC_OK;
  if (cause == FEMU_GRPC_DIAG_ENCODING) return FEMU_GRPC_UNIMPLEMENTED;
  if (cause == FEMU_GRPC_DIAG_LIMIT) return FEMU_GRPC_OUT_OF_RANGE;
  return FEMU_GRPC_INTERNAL;
}

#ifndef C2PULSE
femu_grpc_diag_t femu_grpc_diagnose(femu_slice_t body, const char *encoding, bool eof) {
  femu_grpc_diag_t d = {.encoding = encoding, .eof = eof};
  for (;;) {
    d.header_bytes = grpc_header_bytes(body.len);
    d.flag = body.len ? body.ptr[0] : 0U;
    d.declared = body.len >= 5U ? FemuWireSpec_pack_be32(body.ptr[1], body.ptr[2], body.ptr[3], body.ptr[4]) : 0U;
    d.received = body.len - d.header_bytes;
    /* This diagnostic reproduces the baseline tonic server without negotiated compression.
     * The live transport negotiates its codecs before requesting a rejection diagnostic. */
    if (encoding && strcmp(encoding, "identity") != 0) {
      d.cause = FEMU_GRPC_DIAG_ENCODING;
      return d;
    }
    size_t consumed;
    femu_slice_t payload;
    femu_wire_err_t err = femu_grpc_parse_message(body, &payload, &consumed);
    if (err == FEMU_WIRE_OK) {
      d.complete_frames++;
      if (consumed == body.len) {
        d.cause = eof ? FEMU_GRPC_DIAG_COMPLETE : FEMU_GRPC_DIAG_PENDING;
        return d;
      }
      body.ptr += consumed;
      body.len -= consumed;
      continue;
    }
    uint32_t end = eof ? femu_grpc_end_class(body.len < 5U ? body.len : d.received, d.complete_frames) : 0U;
    d.cause = (femu_grpc_cause_t)grpc_failure_cause(err, eof, end);
    return d;
  }
}

bool femu_grpc_render(femu_grpc_diag_t d, femu_grpc_status_t *raw, femu_grpc_status_t *firestore) {
  *raw = (femu_grpc_status_t){grpc_raw_code(d.cause), ""};
  int n = 0;
  switch (d.cause) {
    case FEMU_GRPC_DIAG_COMPLETE: break;
    case FEMU_GRPC_DIAG_ENCODING:
      n = snprintf(raw->message, sizeof(raw->message), "Content is compressed with `%s` which isn't supported", d.encoding);
      break;
    case FEMU_GRPC_DIAG_COMPRESSED:
      strcpy(raw->message, "protocol error: received message with compressed-flag but no grpc-encoding was specified");
      break;
    case FEMU_GRPC_DIAG_FLAG:
      n = snprintf(raw->message, sizeof(raw->message),
                   "protocol error: received message with invalid compression flag: %u (valid flags are 0 and 1), while sending request",
                   (unsigned)d.flag);
      break;
    case FEMU_GRPC_DIAG_LIMIT:
      n = snprintf(raw->message, sizeof(raw->message),
                   "Error, decoded message length too large: found %u bytes, the limit is: %u bytes",
                   (unsigned)d.declared, FEMU_FIRESTORE_MAX_REQUEST_BYTES);
      break;
    case FEMU_GRPC_DIAG_MISSING: strcpy(raw->message, "Missing request message."); break;
    case FEMU_GRPC_DIAG_EOF: strcpy(raw->message, "Unexpected EOF decoding stream."); break;
    default: return false;
  }
  if (n < 0 || (size_t)n >= sizeof(raw->message)) return false;
  *firestore = *raw;
  if (d.cause == FEMU_GRPC_DIAG_LIMIT) {
    firestore->code = FEMU_GRPC_INVALID_ARGUMENT;
    snprintf(firestore->message, sizeof(firestore->message),
             "Request payload size exceeds the limit: %u bytes.", FEMU_FIRESTORE_MAX_REQUEST_BYTES);
  }
  return true;
}
#endif
