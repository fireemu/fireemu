#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/base/femu_arena.c"
#include "../../native/base/femu_utf8.c"
#include "../../native/wire/generated/FemuWireSpec.c"
#include "../../native/wire/femu_wire.c"
#include "../../native/wire/femu_grpc_diag.c"

uint8_t nondet_byte(void);
uint32_t nondet_word(void);
_Bool nondet_bool(void);

void proof_grpc_diag(void) {
  uint8_t buf[10];
  size_t n = nondet_byte();
  __CPROVER_assume(n <= sizeof(buf));
  for (size_t i = 0; i < n; ++i) buf[i] = nondet_byte();
  const char *enc = nondet_bool() ? "gzip" : NULL;
  bool eof = nondet_bool();
  femu_grpc_diag_t d = femu_grpc_diagnose(femu_slice_from_bytes(buf, n), enc, eof);
  assert(d.encoding == enc && d.eof == eof);
  assert(d.header_bytes <= 5 && d.received + d.header_bytes <= n && d.complete_frames <= n / 5);
  if (enc) assert(d.cause == FEMU_GRPC_DIAG_ENCODING);
  else if (n < 5) {
    assert(d.cause == (!eof ? FEMU_GRPC_DIAG_PENDING : n ? FEMU_GRPC_DIAG_EOF : FEMU_GRPC_DIAG_MISSING));
  } else if (buf[0] == 1) assert(d.cause == FEMU_GRPC_DIAG_COMPRESSED);
  else if (buf[0] > 1) assert(d.cause == FEMU_GRPC_DIAG_FLAG);
  if (d.cause == FEMU_GRPC_DIAG_COMPLETE) assert(eof && d.complete_frames > 0);
  uint8_t b = nondet_byte();
  assert(femu_grpc_tonic_escape(b) == (b < 33 || b >= 127 || b == 34 || b == 35 || b == 37 ||
                                       b == 60 || b == 62 || b == 63 || b == 96 || b == 123 || b == 125));
}

void proof_grpc_render(void) {
  femu_grpc_diag_t d = {.encoding = "gzip", .flag = nondet_byte(), .declared = nondet_word()};
  uint8_t reason = nondet_byte();
  __CPROVER_assume(reason <= FEMU_GRPC_DIAG_EOF);
  d.cause = (femu_grpc_cause_t)reason;
  femu_grpc_status_t raw, normalized;
  bool ok = femu_grpc_render(d, &raw, &normalized);
  if (d.cause == FEMU_GRPC_DIAG_PENDING) assert(!ok);
  if (ok) {
    if (d.cause == FEMU_GRPC_DIAG_LIMIT)
      assert(raw.code == FEMU_GRPC_OUT_OF_RANGE && normalized.code == FEMU_GRPC_INVALID_ARGUMENT);
    else assert(normalized.code == raw.code);
    if (d.cause == FEMU_GRPC_DIAG_ENCODING) assert(raw.code == FEMU_GRPC_UNIMPLEMENTED);
    if (d.cause == FEMU_GRPC_DIAG_COMPLETE) assert(raw.code == FEMU_GRPC_OK);
  }
}

void proof_grpc_message_escape(void) {
  femu_arena_t arena;
  if (!femu_arena_init_bounded(&arena, 32, 32)) return;
  bool tonic = nondet_bool();
  uint8_t b = nondet_byte();
  femu_slice_t result;
  if (grpc_encode_message(femu_slice_from_bytes(&b, 1), tonic, &arena, &result)) {
    bool escape = b == ' ' || (tonic ? femu_grpc_tonic_escape(b) : FemuWireSpec_grpc_msg_needs_pct_encode(b));
    assert(result.len == (escape ? 3 : 1));
    assert(result.ptr[0] == (escape ? '%' : b));
    if (b == ' ') assert(result.ptr[1] == '2' && result.ptr[2] == '0');
  }
  femu_arena_destroy(&arena);
}
