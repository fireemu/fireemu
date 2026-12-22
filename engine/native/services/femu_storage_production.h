#ifndef FEMU_STORAGE_PRODUCTION_H
#define FEMU_STORAGE_PRODUCTION_H

/* The strict profile's framing of Cloud Storage answers as production sends them (reference
 * `crates/fireemu-adapter-http/src/storage_production.rs` and `storage.rs` `production_framing`): which headers an
 * answer carries, the content type's charset, and how a JSON body is laid out and ordered. The emulator profile never
 * reaches this module. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_arena.h"
#include "femu_json.h"
#include "femu_wire.h"
#include "femu_slice.h"

/* The string member `key` of a JSON object, or `false` when it is absent or not a string. */
bool st_str_member(const femu_json_val_t *obj, const char *key, femu_slice_t *out);

/* Which front end answers (`Wire`). `NONE`: a request shape the recordings do not cover, left unframed. */
typedef enum {
  FEMU_ST_WIRE_NONE = 0,
  FEMU_ST_WIRE_GCS = 1,      /* `/storage/v1`, `/upload/storage/v1`, `/download/storage/v1`, `/b/...` */
  FEMU_ST_WIRE_FIREBASE = 2, /* `/v0/b/...` */
  FEMU_ST_WIRE_XML = 3       /* `/{bucket}/{object}` */
} femu_st_wire_t;

/* What the framing needs to know about the request (`Shape`). */
typedef struct {
  femu_st_wire_t wire;
  femu_slice_t method;
  bool media;         /* A GET of an object with `alt=media` */
  bool list;          /* A GET of a bucket listing */
  bool object_read;   /* A GET of one object */
  bool end_user_read; /* A Firebase read with a download token or a `Firebase <ID token>` other than the owner's */
  bool has_origin;
  femu_slice_t origin;
  int64_t now_unix_seconds;
} femu_st_shape_t;

/* The answer being framed, in the storage port's out-parameters. `hdrs` has room for FEMU_ST_FRAME_MAX_HEADERS more. */
typedef struct {
  uint16_t *status;
  const char **ct;
  femu_http_header_t *hdrs;
  size_t *hdr_cnt;
  size_t hdr_cap;
  femu_slice_t *body;
} femu_st_answer_t;

/* `production_etag`: the standard base64 of the protobuf message {1: generation, 2: metageneration}. `out` holds at
 * least 40 bytes; returns the length written (NUL-terminated). */
size_t femu_storage_production_etag(uint64_t generation, uint64_t metageneration, char *out, size_t cap);

/* `http_date`: `Thu, 01 Oct 2026 03:26:31 GMT`. `out` holds at least 32 bytes. */
void femu_storage_http_date(int64_t unix_seconds, char out[32]);

/* `layout_json`: the body in production's layout (two-space indent, the dialect's member order, a final line feed on
 * the JSON API), with every object resource's `etag` rewritten to production's. `false` (and `*out` untouched) for a
 * body that is not a JSON object or array, is already laid out, or for the XML wire. */
bool femu_storage_layout_json(femu_st_wire_t wire, femu_slice_t body, femu_arena_t *arena, femu_slice_t *out);

/* `production_framing`: upper-case charsets, a bare `application/json` on a JSON API 204 without a content type, and
 * the JSON API's error envelope in the Google-fronted layout. `gcs` is the JSON API dialect. */
void femu_storage_production_charset(bool gcs, femu_st_answer_t *a, femu_arena_t *arena);

/* The most headers `femu_storage_production_frame` adds: three for the caching, two `Vary`, the origin's `Vary`, the
 * entity tag, two for the Firebase CORS, `nosniff`, and the three of a reflected origin. */
#define FEMU_ST_FRAME_MAX_HEADERS 13U

/* `frame`: production's header set and body layout for a covered request shape. Returns `true` when the answer was
 * framed (the caller then stamps no emulator CORS headers over it). */
bool femu_storage_production_frame(const femu_st_shape_t *shape, femu_st_answer_t *a, femu_arena_t *arena);

/* The headers the storage port exposes to a browser (`storage_server::EXPOSED_HEADERS`). */
#define FEMU_STORAGE_EXPOSED_HEADERS                                                                         \
  "content-type,x-firebase-storage-version,X-Goog-Upload-Size-Received,x-goog-upload-url,x-goog-upload-command," \
  "x-gupload-uploadid,x-goog-upload-header-content-length,x-goog-upload-header-content-type,"                \
  "x-goog-upload-protocol,x-goog-upload-status,x-goog-upload-chunk-granularity,x-goog-upload-control-url"

#endif
