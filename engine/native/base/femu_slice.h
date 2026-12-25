#ifndef FEMU_SLICE_H
#define FEMU_SLICE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "pal.h"

#define FEMU_MAX_ID_UTF8_BYTES          1500U
#define FEMU_MAX_FIELD_NAME_BYTES       1500U
#define FEMU_MAX_FIELD_PATH_BYTES       1500U
#define FEMU_MAX_ARRAY_MAP_KEY_BYTES    1494U
#define FEMU_MAX_SUBCOLLECTION_DEPTH    100U
#define FEMU_MAX_DOCUMENT_NAME_BYTES    6144U
#define FEMU_MAX_PROJECT_DB_ID_BYTES    63U

typedef struct {
  const uint8_t *ptr;
  size_t len;
} femu_slice_t;

typedef struct {
  uint8_t *ptr;
  size_t len;
} femu_mut_slice_t;

typedef enum {
  FEMU_PATH_OK = 0,
  FEMU_PATH_ERR_INVALID_UTF8,
  FEMU_PATH_ERR_EMPTY_ID,
  FEMU_PATH_ERR_ID_TOO_LONG,
  FEMU_PATH_ERR_SLASH_IN_ID,
  FEMU_PATH_ERR_CONTROL_CHAR,
  FEMU_PATH_ERR_DOT_RESERVED,
  FEMU_PATH_ERR_DOUBLE_UNDERSCORE_RESERVED,
  FEMU_PATH_ERR_MISSING_PREFIX,
  FEMU_PATH_ERR_INVALID_PROJECT_ID,
  FEMU_PATH_ERR_INVALID_DATABASE_ID,
  FEMU_PATH_ERR_ODD_SEGMENTS,
  FEMU_PATH_ERR_DEPTH_EXCEEDED,
  FEMU_PATH_ERR_NAME_TOO_LONG
} femu_path_err_t;

typedef struct {
  femu_slice_t project_id;
  femu_slice_t database_id;
  femu_slice_t relative_path;
  uint32_t collection_depth; /* Number of (collection, document) pairs in [1..100] */
  uint32_t charged_bytes;    /* Firestore storage-size formula: relative_len + 17 */
} femu_doc_path_view_t;

static inline femu_slice_t femu_slice_from_bytes(const uint8_t *ptr, size_t len) {
  femu_slice_t s;
  s.ptr = ptr;
  s.len = len;
  return s;
}

static inline femu_slice_t femu_slice_from_cstr(const char *cstr) {
  femu_slice_t s;
  s.ptr = (const uint8_t *)cstr;
  s.len = cstr == NULL ? 0U : strlen(cstr);
  return s;
}

static inline bool femu_slice_eq(femu_slice_t a, femu_slice_t b) {
  if (a.len != b.len) {
    return false;
  }
  if (a.len == 0U) {
    return true;
  }
  return memcmp(a.ptr, b.ptr, a.len) == 0;
}

#ifndef C2PULSE
#include "femu_slice_cmp.h"
#endif

/* Lexicographical byte-slice comparison matching FemuOrderSpec.lex_cmp (proved for arbitrary lengths
 * in native/base/femu_slice_cmp.h :: femu_bytes_cmp_prefix / femu_bytes_cmp). The shipped fast path
 * trusts only that libc memcmp's sign matches unsigned-byte lexicographical order per C11 7.24.4.1. */
static inline int femu_slice_cmp(femu_slice_t a, femu_slice_t b) {
  size_t min_len = a.len < b.len ? a.len : b.len;
  if (min_len > 0U) {
    int c = memcmp(a.ptr, b.ptr, min_len);
    if (c != 0) {
      return c < 0 ? -1 : 1;
    }
  }
  if (a.len < b.len) {
    return -1;
  }
  if (a.len > b.len) {
    return 1;
  }
  return 0;
}

/* --- C-with-PAL verified UTF-8 step kernel (RFC 3629) --- */

#define FEMU_UTF8_CONT(b) ((b) >= 128 && (b) <= 191)
/* The well-formed sequences of two, three and four bytes (RFC 3629, section 4). */
#define FEMU_UTF8_IS2(a, b) ((a) >= 194 && (a) <= 223 && FEMU_UTF8_CONT(b))
#define FEMU_UTF8_IS3(a, b, c) \
  ((a) >= 224 && (a) <= 239 && FEMU_UTF8_CONT(b) && FEMU_UTF8_CONT(c) && ((a) != 224 || (b) >= 160) && ((a) != 237 || (b) <= 159))
#define FEMU_UTF8_IS4(a, b, c, d) \
  ((a) >= 240 && (a) <= 244 && FEMU_UTF8_CONT(b) && FEMU_UTF8_CONT(c) && FEMU_UTF8_CONT(d) && ((a) != 240 || (b) >= 144) && \
   ((a) != 244 || (b) <= 143))

/*
 * Inspect UTF-8 sequence starting at `text[at]` (`at < size`).
 * Returns byte width in [1..4] if valid RFC 3629 scalar, or 0 if invalid.
 */
static inline size_t femu_utf8_step(_array const uint8_t *text, size_t size, size_t at)
  _requires(text._length == size && at < size)
  _ensures(return <= 4 && return <= size - at)
  _ensures((return == 1) == (text[at] < 128))
  _ensures(size - at >= 2 ==> ((return == 2) == FEMU_UTF8_IS2(text[at], text[at + 1])))
  _ensures(size - at >= 3 ==> ((return == 3) == FEMU_UTF8_IS3(text[at], text[at + 1], text[at + 2])))
  _ensures(size - at >= 4 ==> ((return == 4) == FEMU_UTF8_IS4(text[at], text[at + 1], text[at + 2], text[at + 3])))
{
  uint8_t b0 = text[at];
  if (b0 < 128U) {
    return 1U;
  }
  size_t rem = size - at;
  if (b0 >= 0xC2U && b0 <= 0xDFU) {
    if (rem < 2U) {
      return 0U;
    }
    uint8_t b1 = text[at + 1U];
    return (b1 >= 0x80U && b1 <= 0xBFU) ? 2U : 0U;
  }
  if (b0 >= 0xE0U && b0 <= 0xEFU) {
    if (rem < 3U) {
      return 0U;
    }
    uint8_t b1 = text[at + 1U];
    uint8_t b2 = text[at + 2U];
    if (b2 < 0x80U || b2 > 0xBFU) {
      return 0U;
    }
    if (b0 == 0xE0U) {
      return (b1 >= 0xA0U && b1 <= 0xBFU) ? 3U : 0U;
    }
    if (b0 == 0xEDU) {
      /* Reject UTF-16 surrogates U+D800..U+DFFF (0xED 0xA0..0xBF) */
      return (b1 >= 0x80U && b1 <= 0x9FU) ? 3U : 0U;
    }
    return (b1 >= 0x80U && b1 <= 0xBFU) ? 3U : 0U;
  }
  if (b0 >= 0xF0U && b0 <= 0xF4U) {
    if (rem < 4U) {
      return 0U;
    }
    uint8_t b1 = text[at + 1U];
    uint8_t b2 = text[at + 2U];
    uint8_t b3 = text[at + 3U];
    if (b2 < 0x80U || b2 > 0xBFU || b3 < 0x80U || b3 > 0xBFU) {
      return 0U;
    }
    if (b0 == 0xF0U) {
      return (b1 >= 0x90U && b1 <= 0xBFU) ? 4U : 0U;
    }
    if (b0 == 0xF4U) {
      return (b1 >= 0x80U && b1 <= 0x8FU) ? 4U : 0U;
    }
    return (b1 >= 0x80U && b1 <= 0xBFU) ? 4U : 0U;
  }
  return 0U;
}

/* Public UTF-8 & UTF-16 primitives */
bool femu_utf8_validate(_array const uint8_t *text, size_t size)
  _requires(text._length == size)
  _ensures((_Bool)_inline_pulse($(return) == Utf16.valid (reveal val_text) 0));

bool femu_utf8_utf16_units(_array const uint8_t *text, size_t size, _out size_t *out_units)
  _requires(text._length == size)
  _ensures(return == (size == 0 || *out_units > 0))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*out_units) == Utf16.count (reveal val_text) 0 0))
  _ensures(!return ==> *out_units == 0)
  _ensures(return ==> *out_units <= size);

bool femu_is_dunder_reserved(_array const uint8_t *seg, size_t len)
  _requires(seg._length == len)
  _ensures(return == (len >= 4 && seg[0] == 95 && seg[1] == 95 && seg[len - 2] == 95 && seg[len - 1] == 95));

/* Firestore identifier, field name, and document resource path validation.
 * Note: ProjectId (`1..=63` `[a-z0-9-]`, no leading/trailing `'-'`) and DatabaseId (`"(default)"`
 * or the same `1..=63` kebab-ASCII syntax) intentionally match Fireemu's local emulator namespace
 * rules (`fireemu-core-types/src/ids.rs`), which are broader than Cloud Firestore's CreateDatabase
 * admin API (`4..=63` starting with a letter). */
bool femu_utf8_has_control_char(femu_slice_t s);
femu_path_err_t femu_firestore_validate_id(femu_slice_t seg);
femu_path_err_t femu_firestore_validate_field_name(femu_slice_t name, bool allow_dunder_name);
femu_path_err_t femu_firestore_parse_document_path(femu_slice_t resource_name,
                                                   femu_doc_path_view_t *out_view);

#endif
