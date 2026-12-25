#include "femu_ui_assets.h"
#include "femu_ui_asset_render.h"
#include "femu_ui_asset_scan.h"
#include "femu_ui_asset_type.h"

#include <string.h>

#ifndef FEMU_NO_ZLIB
#include <limits.h>
#include <stdlib.h>
#include <zlib.h>

uint8_t *femu_ui_inflate_asset(const femu_ui_bundle_file_t *file) {
  if (!femu_ui_inflate_fits(file->len, file->raw_len, UINT_MAX)) return NULL;
  uint8_t *raw = malloc(file->raw_len ? file->raw_len : 1U);
  if (!raw) return NULL;
  z_stream z = {0};
  z.next_in = (Bytef *)file->bytes;
  z.avail_in = (uInt)file->len;
  z.next_out = raw;
  z.avail_out = (uInt)file->raw_len;
  if (inflateInit2(&z, MAX_WBITS + 16) == Z_OK) {
    int status = inflate(&z, Z_FINISH);
    bool valid = femu_ui_inflate_complete(status == Z_STREAM_END, z.avail_in, z.total_out, file->raw_len);
    if (inflateEnd(&z) == Z_OK && valid) return raw;
  }
  free(raw);
  return NULL;
}
#endif

/* --- The path rules (reference `assets.rs` `resolve_with`) --- */

#define FEMU_UI_INDEX_AT(s, n, i) (n - (i) == 10 && (s)[i] == 105 && (s)[(i) + 1] == 110 && (s)[(i) + 2] == 100 && \
                                   (s)[(i) + 3] == 101 && (s)[(i) + 4] == 120 && (s)[(i) + 5] == 46 && (s)[(i) + 6] == 104 && \
                                   (s)[(i) + 7] == 116 && (s)[(i) + 8] == 109 && (s)[(i) + 9] == 108)
#define FEMU_UI_MARKER_AT(s, n, i) (n - (i) == 15 && (s)[i] == 102 && (s)[(i) + 1] == 105 && (s)[(i) + 2] == 114 && \
                                    (s)[(i) + 3] == 101 && (s)[(i) + 4] == 101 && (s)[(i) + 5] == 109 && (s)[(i) + 6] == 117 && \
                                    (s)[(i) + 7] == 45 && (s)[(i) + 8] == 117 && (s)[(i) + 9] == 105 && (s)[(i) + 10] == 46 && \
                                    (s)[(i) + 11] == 106 && (s)[(i) + 12] == 115 && (s)[(i) + 13] == 111 && (s)[(i) + 14] == 110)

static bool femu_ui_is_index(_array const uint8_t *s, size_t n, size_t off)
  _requires(off <= n && n <= s._length)
  _ensures(return == FEMU_UI_INDEX_AT(s, n, off))
{
  if (n - off != 10U) return false;
  if (s[off] != 'i' || s[off + 1U] != 'n' || s[off + 2U] != 'd') return false;
  if (s[off + 3U] != 'e' || s[off + 4U] != 'x' || s[off + 5U] != '.') return false;
  if (s[off + 6U] != 'h' || s[off + 7U] != 't' || s[off + 8U] != 'm') return false;
  if (s[off + 9U] != 'l') return false;
  return true;
}

static bool femu_ui_is_marker(_array const uint8_t *s, size_t n, size_t off)
  _requires(off <= n && n <= s._length)
  _ensures(return == FEMU_UI_MARKER_AT(s, n, off))
{
  if (n - off != 15U) return false;
  if (s[off] != 'f' || s[off + 1U] != 'i' || s[off + 2U] != 'r') return false;
  if (s[off + 3U] != 'e' || s[off + 4U] != 'e' || s[off + 5U] != 'm') return false;
  if (s[off + 6U] != 'u' || s[off + 7U] != '-' || s[off + 8U] != 'u') return false;
  if (s[off + 9U] != 'i' || s[off + 10U] != '.' || s[off + 11U] != 'j') return false;
  if (s[off + 12U] != 's' || s[off + 13U] != 'o' || s[off + 14U] != 'n') return false;
  return true;
}

femu_ui_path_class_t femu_ui_path_classify(_array const uint8_t *path, size_t len, _out size_t *rel_off)
  _requires(len <= path._length)
  _ensures(*rel_off <= len && (*rel_off == len || path[*rel_off] != 47))
  _ensures(_forall(size_t j, j < *rel_off ==> path[j] == 47))
  _ensures(0 <= return && return <= 3)
  _ensures((return == 0) == (*rel_off == len || FEMU_UI_INDEX_AT(path, len, *rel_off)))
  _ensures(return != 0 ==> ((return == 1) == (FEMU_UI_MARKER_AT(path, len, *rel_off) || FEMU_UI_DOT_PAIR(path, len))))
  _ensures(return >= 2 ==> ((return == 3) == FEMU_UI_FILE(path, len, *rel_off)))
{
  size_t off = femu_ui_relative_offset(path, len);
  *rel_off = off;
  if (off == len) return FEMU_UI_PATH_INDEX;
  if (femu_ui_is_index(path, len, off)) return FEMU_UI_PATH_INDEX;
  if (femu_ui_is_marker(path, len, off)) return FEMU_UI_PATH_REFUSED;
  if (femu_ui_dot_pair(path, len)) return FEMU_UI_PATH_REFUSED;
  if (femu_ui_file_only(path, len, off)) return FEMU_UI_PATH_FILE_ONLY;
  return FEMU_UI_PATH_FILE_OR_ROUTE;
}
#undef FEMU_UI_INDEX_AT
#undef FEMU_UI_MARKER_AT

femu_ui_asset_kind_t femu_ui_asset_resolve(femu_slice_t path, const femu_ui_bundle_file_t *files, size_t count,
                                           size_t *out_index) {
  if (!path.len) return FEMU_UI_ASSET_INDEX;
  size_t off = 0U;
  femu_ui_path_class_t cls = femu_ui_path_classify(path.ptr, path.len, &off);
  if (cls == FEMU_UI_PATH_INDEX) return FEMU_UI_ASSET_INDEX;
  if (cls == FEMU_UI_PATH_REFUSED) return FEMU_UI_ASSET_NOT_FOUND;
  const uint8_t *rel = path.ptr + off;
  size_t rlen = path.len - off;
  for (size_t i = 0U; i < count; i++) {
    size_t n = strlen(files[i].path);
    if (n == rlen && memcmp(files[i].path, rel, n) == 0) {
      *out_index = i;
      return FEMU_UI_ASSET_FILE;
    }
  }
  return cls == FEMU_UI_PATH_FILE_OR_ROUTE ? FEMU_UI_ASSET_INDEX : FEMU_UI_ASSET_NOT_FOUND;
}

/* --- Headers --- */

const char *femu_ui_content_type(femu_slice_t name) {
  static const uint8_t empty = 0U;
  const uint8_t *p = name.len ? name.ptr : &empty;
  size_t start = femu_ui_extension_start(p, name.len);
  return femu_ui_extension_type(start < name.len ? p + start : &empty, name.len - start);
}

const char *femu_ui_cache_control(femu_ui_asset_kind_t kind, femu_slice_t name) {
  static const uint8_t empty = 0U;
  return femu_ui_asset_cache_header(kind == FEMU_UI_ASSET_FILE, name.len ? name.ptr : &empty, name.len);
}

/* --- index.html --- */

static const char k_fallback_page[] = "<!doctype html><html><head></head><body></body></html>";

bool femu_ui_render_index(const femu_ui_bundle_file_t *files, size_t count, femu_slice_t config_json,
                          femu_slice_t nonce, femu_arena_t *arena, femu_slice_t *out) {
  femu_slice_t page = femu_slice_from_cstr(k_fallback_page);
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(files[i].path, "index.html") == 0) {
      page = femu_slice_from_bytes(files[i].bytes, files[i].len);
      break;
    }
  }
  size_t lt = config_json.len ? femu_ui_config_escapes(config_json.ptr, config_json.len) : 0U;
  static const char k_open1[] = "<script nonce=\"";
  static const char k_open2[] = "\">window.__FIREEMU__ = ";
  static const char k_close[] = ";</script>";
  _Static_assert(sizeof(k_open1) + sizeof(k_open2) + sizeof(k_close) - 3U == 48U, "UI script overhead");
  size_t total;
  if (!femu_ui_index_length(page.len, nonce.len, config_json.len, lt, SIZE_MAX, &total)) return false;
  uint8_t *buf = (uint8_t *)femu_arena_alloc(arena, total);
  if (buf == NULL) return false;
  size_t at = page.len ? femu_ui_script_offset(page.ptr, page.len) : 0U;
  size_t used = 0U;
  if (at && !femu_ui_append_section(buf, total, &used, page.ptr, at)) return false;
  if (!femu_ui_append_section(buf, total, &used, (const uint8_t *)k_open1, sizeof(k_open1) - 1U)) return false;
  if (nonce.len && !femu_ui_append_section(buf, total, &used, nonce.ptr, nonce.len)) return false;
  if (!femu_ui_append_section(buf, total, &used, (const uint8_t *)k_open2, sizeof(k_open2) - 1U)) return false;
  size_t start = 0U;
  for (size_t i = 0U; i < config_json.len; i++) {
    if (config_json.ptr[i] != '<') continue;
    if (i > start && !femu_ui_append_section(buf, total, &used, config_json.ptr + start, i - start)) return false;
    if (!femu_ui_append_section(buf, total, &used, (const uint8_t *)"\\u003c", 6U)) return false;
    start = i + 1U;
  }
  if (start < config_json.len && !femu_ui_append_section(buf, total, &used, config_json.ptr + start, config_json.len - start)) return false;
  if (!femu_ui_append_section(buf, total, &used, (const uint8_t *)k_close, sizeof(k_close) - 1U)) return false;
  if (at < page.len && !femu_ui_append_section(buf, total, &used, page.ptr + at, page.len - at)) return false;
  if (used != total) return false;
  *out = femu_slice_from_bytes(buf, used);
  return true;
}
