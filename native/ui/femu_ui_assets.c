#include "femu_ui_assets.h"

#include <string.h>

/* --- The path rules (reference `assets.rs` `resolve_with`) --- */

femu_ui_path_class_t femu_ui_path_classify(const uint8_t *path, size_t len, size_t *rel_off) {
  /* `path.trim_start_matches('/')` */
  size_t off = 0U;
  while (off < len && path[off] == (uint8_t)'/') off++;
  *rel_off = off;
  const uint8_t *rel = path + off;
  size_t rlen = len - off;
  if (rlen == 0U || (rlen == 10U && memcmp(rel, "index.html", 10U) == 0)) return FEMU_UI_PATH_INDEX;
  if (rlen == 15U && memcmp(rel, "fireemu-ui.json", 15U) == 0) return FEMU_UI_PATH_REFUSED;
  /* `rel.contains("..")`; the last segment starts after the last `/`. */
  size_t last = 0U;
  for (size_t i = 0U; i < rlen; i++) {
    if (i + 1U < rlen && rel[i] == (uint8_t)'.' && rel[i + 1U] == (uint8_t)'.') return FEMU_UI_PATH_REFUSED;
    if (rel[i] == (uint8_t)'/') last = i + 1U;
  }
  for (size_t i = last; i < rlen; i++) {
    if (rel[i] == (uint8_t)'.') return FEMU_UI_PATH_FILE_ONLY;
  }
  return FEMU_UI_PATH_FILE_OR_ROUTE;
}

femu_ui_asset_kind_t femu_ui_asset_resolve(femu_slice_t path, const femu_ui_bundle_file_t *files, size_t count,
                                           size_t *out_index) {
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
  /* `path.rsplit('.').next()`: the text after the last `.` (the whole name when there is none). */
  size_t dot = name.len;
  while (dot > 0U && name.ptr[dot - 1U] != (uint8_t)'.') dot--;
  femu_slice_t ext = dot == 0U ? name : femu_slice_from_bytes(name.ptr + dot, name.len - dot);
  static const struct {
    const char *ext;
    const char *type;
  } k_types[] = {{"html", "text/html; charset=utf-8"},
                 {"js", "text/javascript; charset=utf-8"},
                 {"mjs", "text/javascript; charset=utf-8"},
                 {"css", "text/css; charset=utf-8"},
                 {"json", "application/json; charset=utf-8"},
                 {"map", "application/json; charset=utf-8"},
                 {"webmanifest", "application/json; charset=utf-8"},
                 {"svg", "image/svg+xml"},
                 {"png", "image/png"},
                 {"ico", "image/x-icon"},
                 {"woff2", "font/woff2"},
                 {"woff", "font/woff"},
                 {"txt", "text/plain; charset=utf-8"}};
  for (size_t i = 0U; i < sizeof(k_types) / sizeof(k_types[0]); i++) {
    if (femu_slice_eq(ext, femu_slice_from_cstr(k_types[i].ext))) return k_types[i].type;
  }
  return "application/octet-stream";
}

const char *femu_ui_cache_control(femu_ui_asset_kind_t kind, femu_slice_t name) {
  if (kind == FEMU_UI_ASSET_FILE && name.len >= 7U && memcmp(name.ptr, "assets/", 7U) == 0) {
    return "public, max-age=31536000, immutable";
  }
  return "no-cache";
}

/* --- index.html --- */

static const char k_fallback_page[] = "<!doctype html><html><head></head><body></body></html>";

typedef struct {
  uint8_t *buf;
  size_t len;
  size_t cap;
} ui_out_t;

static void put(ui_out_t *o, const void *bytes, size_t n) {
  if (n > 0U && o->len + n <= o->cap) memcpy(o->buf + o->len, bytes, n);
  o->len += n;
}

bool femu_ui_render_index(const femu_ui_bundle_file_t *files, size_t count, femu_slice_t config_json,
                          femu_slice_t nonce, femu_arena_t *arena, femu_slice_t *out) {
  femu_slice_t page = femu_slice_from_cstr(k_fallback_page);
  for (size_t i = 0U; i < count; i++) {
    if (strcmp(files[i].path, "index.html") == 0) {
      page = femu_slice_from_bytes(files[i].bytes, files[i].len);
      break;
    }
  }
  size_t lt = 0U;
  for (size_t i = 0U; i < config_json.len; i++) lt += config_json.ptr[i] == (uint8_t)'<' ? 1U : 0U;
  static const char k_open1[] = "<script nonce=\"";
  static const char k_open2[] = "\">window.__FIREEMU__ = ";
  static const char k_close[] = ";</script>";
  size_t total = page.len + sizeof(k_open1) - 1U + nonce.len + sizeof(k_open2) - 1U + config_json.len + 5U * lt +
                 sizeof(k_close) - 1U;
  ui_out_t o = {(uint8_t *)femu_arena_alloc(arena, total > 0U ? total : 1U), 0U, total};
  if (o.buf == NULL) return false;
  /* The first `</head>`, or the front of the page. */
  size_t at = 0U;
  for (size_t i = 0U; i + 7U <= page.len; i++) {
    if (memcmp(page.ptr + i, "</head>", 7U) == 0) {
      at = i;
      break;
    }
  }
  put(&o, page.ptr, at);
  put(&o, k_open1, sizeof(k_open1) - 1U);
  put(&o, nonce.ptr, nonce.len);
  put(&o, k_open2, sizeof(k_open2) - 1U);
  for (size_t i = 0U; i < config_json.len; i++) {
    if (config_json.ptr[i] == (uint8_t)'<') {
      put(&o, "\\u003c", 6U);
    } else {
      put(&o, config_json.ptr + i, 1U);
    }
  }
  put(&o, k_close, sizeof(k_close) - 1U);
  put(&o, page.ptr + at, page.len - at);
  *out = femu_slice_from_bytes(o.buf, o.len);
  return o.len == total;
}
