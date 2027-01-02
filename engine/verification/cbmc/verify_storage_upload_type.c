#include <assert.h>
#include "femu_storage_upload_type.h"

size_t nondet_size(void);
uint64_t nondet_u64(void);
uint8_t nondet_byte(void);

void proof_storage_upload_type(void) {
  uint8_t name[10];
  size_t len = nondet_size();
  __CPROVER_assume(len <= sizeof(name));
  for (size_t i = 0; i < len; i++) name[i] = nondet_byte();

  /* Scan components from the front and find the last dot within each. */
  size_t start = 0, end = 0, dot = 0;
  bool text = false;
  for (size_t i = 0; i <= len; i++) {
    if (i < len && name[i] != '/') {
      if (name[i] == '.') dot = i;
      continue;
    }
    if (start == 0 || i != start + 1 || name[start] != '.') {
      end = i;
      text = dot > start && end - dot == 4 &&
             (name[dot + 1] == 'T' || name[dot + 1] == 't') &&
             (name[dot + 2] == 'X' || name[dot + 2] == 'x') &&
             (name[dot + 3] == 'T' || name[dot + 3] == 't');
    }
    start = i + 1;
  }
  /* At every offset, compare the escape decision to decoding a two-byte UTF-8 code point in U+0080..U+009F. */
  if (len > 0) {
    size_t pos = nondet_size();
    __CPROVER_assume(pos < len);
    bool c1 = false;
    if (pos + 1 < len && (name[pos] & 0xe0) == 0xc0 && (name[pos + 1] & 0xc0) == 0x80) {
      unsigned scalar = ((name[pos] & 0x1fU) << 6) | (name[pos + 1] & 0x3fU);
      c1 = scalar >= 128 && scalar < 160;
    }
    bool escape = femu_storage_debug_c1(name, len, pos);
    assert(escape == c1);
    if (escape) assert(name[pos + 1] >= 128 && name[pos + 1] <= 159);
  }

  size_t observed = femu_storage_upload_name_end(name, len);
  assert(observed == end);
  assert(femu_storage_upload_txt(name, observed) == text);

  size_t length = nondet_size();
  assert(!femu_storage_default_content_type(true, length));
  assert(femu_storage_default_content_type(false, length) == (length == 0));

  assert(!femu_storage_multipart_typed(false, false, false));
  assert(!femu_storage_multipart_typed(false, true, false));
  assert(!femu_storage_multipart_typed(true, false, false));
  assert(femu_storage_multipart_typed(true, true, false));

  assert(!femu_storage_multipart_typed(false, false, true));
  assert(!femu_storage_multipart_typed(false, true, true));
  assert(femu_storage_multipart_typed(true, false, true));
  assert(femu_storage_multipart_typed(true, true, true));

  uint64_t field = nondet_u64();
  /* Any field that fits the 64 KiB metadata document fits the variable-width type. */
  if (field <= 65536ULL) assert(femu_storage_content_type_fits(true, field));
  if (field > 255ULL && field <= 65536ULL) assert(!femu_storage_content_type_fits(false, field));
  assert(femu_storage_content_type_fits(true, field) == (field < 2147483648ULL));
  assert(femu_storage_content_type_fits(false, field) == (field < 256ULL));
}
