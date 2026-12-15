#include <assert.h>
#include "../../native/services/femu_storage_xml.c"

static uint8_t hash[32];

void femu_sha256(femu_slice_t body, uint8_t out[32]) {
  assert(body.len == 1 && body.ptr[0] == 42);
  memcpy(out, hash, 32);
}

extern uint8_t nondet_byte(void);

void proof_storage_payload(void) {
  uint8_t canonical[66] = {'x', '\n'}, body = 42;
  const char *hex = "0123456789abcdef";
  uint8_t ch = nondet_byte(), digit = nondet_byte();
  assert(femu_storage_hex_matches(ch, digit) == (digit < 16 && ch == hex[digit]));
  for (size_t i = 0; i < 32; ++i) {
    hash[i] = nondet_byte();
    canonical[2 + 2*i] = hex[hash[i] / 16];
    canonical[3 + 2*i] = hex[hash[i] % 16];
  }
  uint8_t pos = nondet_byte();
  __CPROVER_assume(pos < 64);
  uint8_t original = canonical[2 + pos];
  uint8_t replacement = nondet_byte();
  __CPROVER_assume(replacement != '\n');
  canonical[2 + pos] = replacement;
  femu_slice_t data = femu_slice_from_bytes(&body, 1);
  assert(femu_storage_v4_body_matches(femu_slice_from_bytes(canonical, 66), data) == (original == replacement));
  assert(!femu_storage_v4_body_matches(femu_slice_from_bytes(canonical, 65), data));
  assert(femu_storage_v4_body_matches(femu_slice_from_cstr("x\nUNSIGNED-PAYLOAD"), data));
  assert(!femu_storage_v4_body_matches(femu_slice_from_cstr(""), data));
}
