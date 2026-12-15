#define FEMU_SCALAR_SCANS 1
#include <assert.h>
#include "../../native/services/femu_services.c"

bool nondet_bool(void);

/* Bound the codec interfaces to one encoded value or allocation failure. */
femu_crypto_err_t femu_base64_std_encode(femu_slice_t raw, femu_arena_t *arena, femu_slice_t *encoded) {
  assert(raw.len == 16U);
  if (nondet_bool()) return FEMU_CRYPTO_ERR_OOM;
  *encoded = femu_slice_from_cstr("AA==");
  return FEMU_CRYPTO_OK;
}

femu_json_err_t femu_json_write(const femu_json_val_t *val, femu_arena_t *arena, femu_slice_t *encoded) {
  assert(val->kind == FEMU_JSON_STRING);
  if (nondet_bool()) return FEMU_JSON_ERR_OOM;
  *encoded = femu_slice_from_cstr("\"AA==\"");
  return FEMU_JSON_OK;
}

void proof_wc_write(void) {
  femu_arena_t arena = {0};
  uint8_t token[16] = {0};
  uint8_t *bytes = NULL;
  size_t len = 0;
  femu_i128_t now = {0};
  bool handshake = nondet_bool();
  if (wc_write_result(&arena, handshake ? "id" : NULL, token, NULL, 0U, now, &bytes, &len)) {
    assert(len == (handshake ? sizeof("[{\"streamToken\":\"AA==\",\"streamId\":\"AA==\",\"writeResults\":[]}]") - 1U
                            : sizeof("[{\"streamToken\":\"AA==\",\"writeResults\":[]}]") - 1U));
    assert(bytes[0] == '[' && bytes[len - 1] == ']');
    free(bytes);
  } else {
    assert(!bytes && !len);
  }
}

void proof_wc_write_reset(void) {
  static femu_services_t svc;
  femu_grpc_write_stream_t ws = {0};
  svc.stream_epoch = 2U;
  ws.incarnation = 1U;
  uint32_t status;
  const char *message;
  uint8_t *bytes;
  size_t len;
  bool mutated;
  femu_slice_t empty = {0};
  femu_i128_t now = {0};
  assert(femu_services_wc_write_step(&svc, &ws, empty, empty, now, NULL, &status, &message, &bytes, &len, &mutated));
  assert(status == FEMU_GRPC_ABORTED && !mutated && !bytes && !len);
}
