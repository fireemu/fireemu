#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/wire/femu_wire.c"
#include "../../native/services/femu_services.c"

_Bool nondet_bool(void);
uint8_t nondet_byte(void);
size_t nondet_size(void);

typedef struct {
  const uint8_t *bytes;
  bool accept;
  unsigned calls;
} frame_observer_t;

static bool observe_listen_block(void *ctx, const uint8_t *bytes, size_t length) {
  frame_observer_t *state = ctx;
  assert(bytes == state->bytes && length == FEMU_LISTEN_BLOCK_BYTES - 5U);
  assert(bytes[0] == 47U && bytes[length - 1U] == 84U);
  state->calls++;
  return state->accept;
}

/* An empty frame fits exactly. One payload byte requires flushing first. A frame larger than a block is rejected before the sink sees anything. */
void proof_fs_rpc_frame(void) {
  size_t start = FEMU_LISTEN_BLOCK_BYTES - 5U;
  /* Keep the allocation symbolic to avoid enumerating all 16 MiB on a byte write. Only a full-size block reaches the encoder. */
  size_t capacity = nondet_size();
  if (capacity > FEMU_LISTEN_BLOCK_BYTES) return;
  uint8_t *block = malloc(capacity);
  if (!block) return;
  if (capacity != FEMU_LISTEN_BLOCK_BYTES) {
    free(block);
    return;
  }
  block[0] = 47U;
  block[start - 1U] = 84U;
  frame_observer_t observer = {.bytes = block, .accept = nondet_bool()};
  femu_listen_sink_t sink = {.ctx = &observer, .append = observe_listen_block};
  svc_buf_t buffer = {.buf = block, .len = start, .cap = FEMU_LISTEN_BLOCK_BYTES, .listen_sink = &sink};
  bool large = nondet_bool(), spill = nondet_bool();
  uint8_t payload = nondet_byte();
  size_t bytes = large ? FEMU_LISTEN_BLOCK_BYTES : (size_t)spill;
  bool ok;
  if (large) ok = sbuf_put_grpc_frame(&buffer, block, FEMU_LISTEN_BLOCK_BYTES);
  else if (spill) ok = sbuf_put_grpc_frame(&buffer, &payload, 1U);
  else ok = sbuf_put_grpc_frame(&buffer, &payload, 0U);
  assert(ok == (!large && (!spill || observer.accept)));
  assert(observer.calls == (unsigned)(!large && spill));
  assert(buffer.buf == block && !buffer.oom);
  if (ok) {
    size_t at = spill ? 0U : start;
    assert(buffer.len == at + 5U + bytes);
    assert(block[at] == 0U && block[at + 1U] == 0U && block[at + 2U] == 0U && block[at + 3U] == 0U);
    assert(block[at + 4U] == bytes);
    if (spill) assert(block[5] == payload);
  } else {
    assert(buffer.len == start && block[0] == 47U && block[start - 1U] == 84U);
  }
  sbuf_free(&buffer);
}
