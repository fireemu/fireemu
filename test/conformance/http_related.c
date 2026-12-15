#include "../../native/services/femu_storage.c"
#include <stdio.h>

int http_related(femu_slice_t body, const char *type) {
  femu_slice_t boundary, first, second, content_type;
  if (!extract_multipart_boundary(femu_slice_from_cstr(type), &boundary) ||
      !parse_multipart_two_parts(body, boundary, &first, &content_type, &second, NULL)) {
    printf("invalid");
    return 0;
  }
  fwrite(first.ptr, 1, first.len, stdout);
  putchar('\n');
  fwrite(content_type.ptr, 1, content_type.len, stdout);
  putchar('\n');
  fwrite(second.ptr, 1, second.len, stdout);
  return 0;
}
