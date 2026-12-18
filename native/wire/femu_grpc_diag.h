#ifndef FEMU_GRPC_DIAG_H
#define FEMU_GRPC_DIAG_H

#include "femu_wire.h"

/* A snapshot of a unary request, without decoding the payload. Encoding is a borrowed,
 * validated, printable ASCII header value (NULL if absent). Lengths refer to the current frame. */
typedef enum {
  FEMU_GRPC_DIAG_COMPLETE, FEMU_GRPC_DIAG_PENDING, FEMU_GRPC_DIAG_ENCODING,
  FEMU_GRPC_DIAG_COMPRESSED, FEMU_GRPC_DIAG_FLAG, FEMU_GRPC_DIAG_LIMIT,
  FEMU_GRPC_DIAG_MISSING, FEMU_GRPC_DIAG_EOF
} femu_grpc_cause_t;

typedef struct {
  const char *encoding;
  bool eof;
  uint8_t header_bytes, flag;
  uint32_t declared;
  size_t received, complete_frames;
  femu_grpc_cause_t cause;
} femu_grpc_diag_t;

typedef struct {
  uint32_t code;
  char message[512];
} femu_grpc_status_t;

femu_grpc_diag_t femu_grpc_diagnose(femu_slice_t body, const char *encoding, bool eof);
/* False for a pending snapshot or if the supplied encoding exceeds the rendering capacity. */
bool femu_grpc_render(femu_grpc_diag_t d, femu_grpc_status_t *raw, femu_grpc_status_t *firestore);
bool femu_grpc_encoding_valid(_array const uint8_t *buf, size_t len, size_t capacity)
  _requires(buf._length == len)
  _ensures(return ==> len < capacity)
  _ensures((len == 0 && capacity > 0) ==> return);

/* tonic percent-encodes controls, space, DEL and above, and the bytes " # % < > ` ? { } of a grpc-message. */
bool femu_grpc_tonic_escape(uint8_t b)
  _ensures(return == (b < 33 || b > 126 || b == 34 || b == 35 || b == 37 || b == 60 || b == 62 || b == 63 || b == 96 ||
                      b == 123 || b == 125));

#endif
