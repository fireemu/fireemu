#ifndef FEMU_GOOGLE_JSON_H
#define FEMU_GOOGLE_JSON_H

#include "femu_slice.h"
#include "femu_arena.h"

/* Append to caller-owned storage without a trailing NUL. Inputs are valid UTF-8 slices disjoint from the output. On insufficient space the buffer holds the fitting prefix and the function returns false. Raw quotes preserve control bytes and require outer JSON encoding before transmission. */
typedef struct {
  char *data;
  size_t capacity;
  size_t len;
} femu_google_buf_t;

typedef enum { FEMU_GOOGLE_JSON, FEMU_GOOGLE_BOUNDED, FEMU_GOOGLE_RAW, FEMU_GOOGLE_LITERAL } femu_google_quote_t;
typedef enum { FEMU_GOOGLE_UNKNOWN, FEMU_GOOGLE_ROOT, FEMU_GOOGLE_INVALID, FEMU_GOOGLE_ONEOF, FEMU_GOOGLE_QUERY } femu_google_form_t;

bool femu_google_field(femu_google_buf_t *path, femu_slice_t name);
bool femu_google_index(femu_google_buf_t *path, size_t index, bool map_entry);
bool femu_google_map_key(femu_google_buf_t *out, femu_slice_t key);
bool femu_google_echo(femu_google_buf_t *out, femu_slice_t text);
bool femu_google_quote(femu_google_buf_t *out, femu_google_quote_t mode, femu_slice_t key);

/* Supply the quoted key for UNKNOWN/ROOT, the rendered detail for INVALID (kind may be empty), or the unquoted conflicting field for ONEOF (kind names the group). */
bool femu_google_message(femu_google_buf_t *out, femu_google_form_t form, femu_slice_t path,
                         femu_slice_t kind, femu_slice_t value);

/* LITERAL passes a pre-rendered detail through unchanged. A NULL data pointer counts bytes. */
bool femu_google_describe(femu_google_buf_t *out, femu_google_form_t form, femu_slice_t path,
                          femu_slice_t kind, femu_google_quote_t mode, femu_slice_t value);

/* Preserve snprintf-style prefix truncation and stop raw or bounded text at the first NUL in services with fixed storage. */
char *femu_google_format(char *dst, size_t capacity, femu_google_form_t form, const char *path,
                         const char *kind, femu_google_quote_t mode, femu_slice_t value);
size_t femu_google_indexed(char *dst, size_t capacity, const char *field, size_t index, bool entry, const char *child);

/* Keep arena allocation outside the standalone renderer. */
static inline femu_slice_t femu_google_description(femu_arena_t *arena, femu_google_form_t form, femu_slice_t path,
                                                   femu_slice_t kind, femu_google_quote_t mode, femu_slice_t value) {
  femu_google_buf_t b = {NULL, SIZE_MAX - 1, 0};
  if (!femu_google_describe(&b, form, path, kind, mode, value)) return (femu_slice_t){0};
  b.data = femu_arena_alloc(arena, b.len + 1);
  if (!b.data) return (femu_slice_t){0};
  b.capacity = b.len;
  b.len = 0;
  if (!femu_google_describe(&b, form, path, kind, mode, value)) return (femu_slice_t){0};
  b.data[b.len] = 0;
  return femu_slice_from_bytes((const uint8_t *)b.data, b.len);
}

#endif
