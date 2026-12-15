#ifndef FEMU_GOOGLE_JSON_H
#define FEMU_GOOGLE_JSON_H

#include "femu_slice.h"

/* Append to caller-owned storage without a trailing NUL. Inputs are valid UTF-8 slices disjoint from the output. Discard partial output on false. Raw quotes preserve control bytes and require outer JSON encoding before transmission. */
typedef struct {
  char *data;
  size_t capacity;
  size_t len;
} femu_google_buf_t;

typedef enum { FEMU_GOOGLE_JSON, FEMU_GOOGLE_BOUNDED, FEMU_GOOGLE_RAW } femu_google_quote_t;
typedef enum { FEMU_GOOGLE_UNKNOWN, FEMU_GOOGLE_ROOT, FEMU_GOOGLE_INVALID, FEMU_GOOGLE_ONEOF } femu_google_form_t;

bool femu_google_field(femu_google_buf_t *path, femu_slice_t name);
bool femu_google_index(femu_google_buf_t *path, size_t index, bool map_entry);
bool femu_google_map_key(femu_google_buf_t *out, femu_slice_t key);
bool femu_google_echo(femu_google_buf_t *out, femu_slice_t text);
bool femu_google_quote(femu_google_buf_t *out, femu_google_quote_t mode, femu_slice_t key);

/* Supply the quoted key for UNKNOWN/ROOT, the rendered detail for INVALID (kind may be empty), or the unquoted conflicting field for ONEOF (kind names the group). */
bool femu_google_message(femu_google_buf_t *out, femu_google_form_t form, femu_slice_t path,
                         femu_slice_t kind, femu_slice_t value);

#endif
