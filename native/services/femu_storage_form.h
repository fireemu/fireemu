#ifndef FEMU_STORAGE_FORM_H
#define FEMU_STORAGE_FORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_slice.h"

/* The form upload of Cloud Storage's XML API (`POST /{bucket}` with a `multipart/form-data` body): the body's parts
 * (reference `crates/fireemu-adapter-http/src/storage.rs` `parse_form_data`, `split_multipart_parts`,
 * `split_headers`) and the strict profile's judgement of the policy document the form carries (`storage_xml.rs`
 * `check_post_policy`). Both are pure; the route that stores the object is `femu_storage.c` `se_form_upload`. */

/* Rust's `str::trim`: leading and trailing Unicode White_Space removed. */
femu_slice_t femu_storage_form_trim(femu_slice_t s);

/* One part: a field (`name` and `value`, the value read as UTF-8 with each malformed part U+FFFD, as
 * `String::from_utf8_lossy` reads it) or the file (a part whose Content-Disposition names a `filename`; `value` is
 * its bytes and `content_type` its Content-Type header when `has_content_type`). */
typedef struct {
  bool file;
  femu_slice_t name;
  femu_slice_t value;
  bool has_content_type;
  femu_slice_t content_type;
} femu_st_form_part_t;

typedef struct {
  femu_st_form_part_t *parts;
  size_t count;
} femu_st_form_t;

typedef enum {
  FEMU_ST_FORM_OK = 0,
  FEMU_ST_FORM_OOM,
  /* `*error` holds the reference's message (the route answers it as a 400 text/html body). */
  FEMU_ST_FORM_REFUSED
} femu_st_form_result_t;

/* `parse_form_data(content_type, body)`. `content_type` is the request's Content-Type header. On REFUSED, `*error`
 * is the text the reference answers (`Bad content type. <header>`, `multipart boundary is too long`, the missing
 * separator or the missing name). Slices point into `body`, `content_type` or `arena`. */
femu_st_form_result_t femu_storage_parse_form_data(femu_slice_t content_type, femu_slice_t body, femu_arena_t *arena,
                                                   femu_st_form_t *out, femu_slice_t *error);

/* `PolicyFault`. */
typedef enum {
  FEMU_ST_POLICY_OK = 0,
  FEMU_ST_POLICY_UNSIGNED,
  FEMU_ST_POLICY_MALFORMED,
  FEMU_ST_POLICY_EXPIRED,
  FEMU_ST_POLICY_CONDITION,
  FEMU_ST_POLICY_TOO_LARGE,
  FEMU_ST_POLICY_TOO_SMALL,
  FEMU_ST_POLICY_OOM
} femu_st_policy_t;

/* `check_post_policy(form, bucket, file_len, now_unix)`: `names` and `values` are every non-file field, the object
 * name included as `key`, in form order. `*detail` is the reason of a MALFORMED fault or the condition (as serde_json
 * writes it) of a CONDITION fault; empty otherwise. */
femu_st_policy_t femu_storage_check_post_policy(const femu_slice_t *names, const femu_slice_t *values, size_t count,
                                                femu_slice_t bucket, uint64_t file_len, int64_t now_unix,
                                                femu_arena_t *arena, femu_slice_t *detail);

#endif
