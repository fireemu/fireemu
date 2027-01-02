#include <assert.h>

#include "femu_storage.c"

_Bool nondet_bool(void);

void proof_storage_multipart_type(void) {
  /* Each part independently supplies a Content-Type or a different header of the same length. */
  uint8_t body[] = "--A\nContent-Type:\n\n{}\n--A\nContent-Type:\n\nx\n--A--";
  bool first = nondet_bool(), second = nondet_bool();
  body[sizeof("--A\n") - 1U] = first ? 'C' : 'X';
  body[sizeof("--A\nContent-Type:\n\n{}\n--A\n") - 1U] = second ? 'c' : 'X';
  femu_slice_t meta, type, media;
  bool typed, media_typed;
  bool split = parse_multipart_two_parts(femu_slice_from_bytes(body, sizeof(body) - 1U), femu_slice_from_cstr("A"),
                                         &meta, &type, &media, false, &typed, &media_typed);
  assert(split);
  assert(media_typed == second);
  assert(typed == (first && second));
  assert(type.len == 0U);
  assert(meta.len == 2U && meta.ptr[0] == '{' && meta.ptr[1] == '}');
  assert(media.len == 1U && media.ptr[0] == 'x');
}
