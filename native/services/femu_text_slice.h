#ifndef FEMU_TEXT_SLICE_H
#define FEMU_TEXT_SLICE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "femu_fs_admin_text.h"
#include "femu_slice.h"
#include "femu_svc_ascii.h"

/* The proved byte scanners over `femu_slice_t`, shared by the Firestore and Storage services. */

/* `s` is the C string `lit`, ignoring ASCII case. */
static inline bool ascii_ieq_cstr(femu_slice_t s, const char *lit) {
  return femu_svc_ieq(s.ptr, s.len, (const uint8_t *)lit, strlen(lit));
}

/* `s` without the ASCII white space (space, TAB to CR) at its ends. */
static inline femu_slice_t femu_text_trim(femu_slice_t s) {
  size_t start = femu_fs_trim_start(s.ptr, s.len);
  size_t end = femu_fs_trim_end(s.ptr, start, s.len);
  return femu_slice_from_bytes(s.ptr + start, end - start);
}

#endif
