#include <assert.h>
#include "femu_storage_mpu_pal.h"

void proof_storage_mpu(uint64_t n, uint64_t prev, uint64_t size) {
  assert(femu_mpu_number(n) == (n != 0 && n < 10001));
  assert(femu_mpu_follows(prev,n,size) == !(n <= prev || (prev != 0 && size < 5*1024*1024)));
}

#include "femu_storage.c"

uint8_t nondet_byte(void);
_Bool nondet_bool(void);

void proof_storage_mpu_xml(void) {
  uint8_t bytes[8] = {'<', 'P', '>', nondet_byte(), nondet_byte(), nondet_byte(), '<', '/'};
  femu_slice_t cursor = femu_slice_from_bytes(bytes, sizeof(bytes));
  assert(mpu_take(&cursor, "<P>"));
  femu_slice_t value = mpu_value(&cursor);
  assert(value.len <= 3 && cursor.len >= 2 && cursor.ptr[0] == '<');
  assert(cursor.ptr + cursor.len == bytes + sizeof(bytes));
  assert(value.ptr >= bytes + 3 && value.ptr + value.len <= cursor.ptr);
  const char *expected = "\"900150983cd24fb0d6963f7d28e17f72\"";
  uint8_t escaped[] = "&quot;900150983cd24fb0d6963f7d28e17f72&quot;";
  uint8_t quoted[] = "\"900150983cd24fb0d6963f7d28e17f72\"";
  size_t pos = nondet_byte() % 32U;
  uint8_t byte = nondet_byte();
  escaped[6 + pos] = quoted[1 + pos] = byte;
  bool equal = byte == (uint8_t)expected[1 + pos];
  assert(mpu_match(femu_slice_from_bytes(escaped, sizeof(escaped) - 1), expected) == equal);
  assert(mpu_match(femu_slice_from_bytes(quoted, sizeof(quoted) - 1), expected) == equal);
  femu_storage_upload_t u = {0};
  u.state = nondet_bool() ? FEMU_ST_UPLOAD_ACTIVE : FEMU_ST_UPLOAD_FREE;
  u.upload_id[0] = nondet_byte();
  u.bucket[0] = nondet_byte();
  u.bucket_len = 1;
  assert(mpu_active(&u, femu_slice_from_cstr("b")) ==
         (u.state == FEMU_ST_UPLOAD_ACTIVE && u.upload_id[0] == 'x' && u.bucket[0] == 'b'));
}
