/* The Emulator UI's static-file path rules (native/ui/femu_ui_assets.c `femu_ui_path_classify`): equal to an
 * independent restatement of the reference `assets.rs` `resolve_with` on every input of up to 16 bytes, and never
 * reading outside the input. Additional checks cover repeated entries in a fixed table and response headers. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>

#include "../../native/ui/femu_ui_assets.c"

uint8_t nondet_u8(void);
size_t nondet_size(void);

#define UIP_MAX 16U

static bool uip_eq(const uint8_t *p, size_t n, const char *lit, size_t lit_len) {
  if (n != lit_len) return false;
  for (size_t i = 0U; i < n; i++) {
    if (p[i] != (uint8_t)lit[i]) return false;
  }
  return true;
}

void proof_ui_path_classify(void) {
  uint8_t buf[UIP_MAX];
  size_t len = nondet_size();
  __CPROVER_assume(len <= UIP_MAX);
  for (size_t i = 0U; i < UIP_MAX; i++) {
    buf[i] = nondet_u8();
    /* The interesting alphabet: separators, dots and the letters of the two special names. */
    __CPROVER_assume(buf[i] == '/' || buf[i] == '.' || buf[i] == 'i' || buf[i] == 'n' || buf[i] == 'd' ||
                     buf[i] == 'e' || buf[i] == 'x' || buf[i] == 'h' || buf[i] == 't' || buf[i] == 'm' ||
                     buf[i] == 'l' || buf[i] == 'f' || buf[i] == 'r' || buf[i] == '-' || buf[i] == 'u' ||
                     buf[i] == 'j' || buf[i] == 's' || buf[i] == 'o' || buf[i] == 0U || buf[i] == 0x7FU);
  }
  /* The reference: trim every leading `/`, then the index names, the refused names, the dotted last segment. */
  size_t off = 0U;
  while (off < len && buf[off] == '/') off++;
  const uint8_t *rel = buf + off;
  size_t rlen = len - off;
  bool dotdot = false;
  size_t last = 0U;
  for (size_t i = 0U; i < rlen; i++) {
    if (i + 1U < rlen && rel[i] == '.' && rel[i + 1U] == '.') dotdot = true;
    if (rel[i] == '/') last = i + 1U;
  }
  bool dotted = false;
  for (size_t i = last; i < rlen; i++) {
    if (rel[i] == '.') dotted = true;
  }
  femu_ui_path_class_t want;
  if (rlen == 0U || uip_eq(rel, rlen, "index.html", 10U)) {
    want = FEMU_UI_PATH_INDEX;
  } else if (uip_eq(rel, rlen, "fireemu-ui.json", 15U) || dotdot) {
    want = FEMU_UI_PATH_REFUSED;
  } else if (dotted) {
    want = FEMU_UI_PATH_FILE_ONLY;
  } else {
    want = FEMU_UI_PATH_FILE_OR_ROUTE;
  }
  size_t got_off = 99U;
  femu_ui_path_class_t got = femu_ui_path_classify(buf, len, &got_off);
  assert(got == want);
  assert(got_off == off);
  /* A `..` anywhere is never looked up. */
  if (dotdot) assert(got == FEMU_UI_PATH_REFUSED);
}

/* Even when every field is SIZE_MAX the reference expression fits in 128 bits. */
void proof_ui_index_length(void) {
  _Static_assert(sizeof(size_t) <= sizeof(uint64_t), "UI length oracle requires size_t of at most 64 bits");
  size_t page = nondet_size(), nonce = nondet_size(), json = nondet_size(), escaped = nondet_size();
  size_t limit = nondet_size(), total = nondet_size();
  unsigned __int128 expected = (unsigned __int128)page + nonce + json + 5U * (unsigned __int128)escaped + 48U;
  bool fits = femu_ui_index_length(page, nonce, json, escaped, limit, &total);
  assert(fits == (expected <= limit));
  assert(total == (fits ? expected : 0U));
}

/* Read the last extension from left to right, independently of the production reverse scan. */
void proof_ui_response_headers(void) {
  uint8_t name[13];
  size_t n = nondet_size();
  __CPROVER_assume(n <= sizeof(name));
  size_t off = 0U;
  for (size_t i = 0U; i < n; i++) {
    name[i] = nondet_u8();
    if (name[i] == '.') off = i + 1U;
  }
  femu_slice_t input = femu_slice_from_bytes(n ? name : NULL, n);
  const uint8_t *ext = name + off;
  size_t len = n - off;
  const char *want = "application/octet-stream";
  if (uip_eq(ext, len, "html", 4U)) want = "text/html; charset=utf-8";
  if (uip_eq(ext, len, "js", 2U) || uip_eq(ext, len, "mjs", 3U)) want = "text/javascript; charset=utf-8";
  if (uip_eq(ext, len, "css", 3U)) want = "text/css; charset=utf-8";
  if (uip_eq(ext, len, "json", 4U) || uip_eq(ext, len, "map", 3U) || uip_eq(ext, len, "webmanifest", 11U)) {
    want = "application/json; charset=utf-8";
  }
  if (uip_eq(ext, len, "svg", 3U)) want = "image/svg+xml";
  if (uip_eq(ext, len, "png", 3U)) want = "image/png";
  if (uip_eq(ext, len, "ico", 3U)) want = "image/x-icon";
  if (uip_eq(ext, len, "woff", 4U)) want = "font/woff";
  if (uip_eq(ext, len, "woff2", 5U)) want = "font/woff2";
  if (uip_eq(ext, len, "txt", 3U)) want = "text/plain; charset=utf-8";
  assert(strcmp(femu_ui_content_type(input), want) == 0);

  uint8_t kind = nondet_u8();
  __CPROVER_assume(kind <= FEMU_UI_ASSET_FILE);
  bool hashed = kind == FEMU_UI_ASSET_FILE && n >= 7U && uip_eq(name, 7U, "assets/", 7U);
  assert(strcmp(femu_ui_cache_control((femu_ui_asset_kind_t)kind, input),
                hashed ? "public, max-age=31536000, immutable" : "no-cache") == 0);
}

/* Repeated keys must resolve to the first file. A missing route falls back to the index. */
void proof_ui_asset_select(void) {
  static const femu_ui_bundle_file_t files[] = {{"a.b", NULL, 0U, 0U, false}, {"app", NULL, 0U, 0U, false}, {"a.b", NULL, 0U, 0U, false}};
  uint8_t path[6];
  size_t n = nondet_size(), count = nondet_size();
  __CPROVER_assume(n <= sizeof(path) && count <= 3U);
  for (size_t i = 0U; i < n; i++) path[i] = nondet_u8();
  size_t off = 0U;
  while (off < n && path[off] == '/') off++;
  bool refused = false, dot = false;
  for (size_t i = off; i < n; i++) {
    if (path[i] == '/') dot = false;
    if (path[i] == '.') {
      dot = true;
      if (i > off && path[i - 1U] == '.') refused = true;
    }
  }
  size_t index = SIZE_MAX;
  femu_slice_t input = femu_slice_from_bytes(n ? path : NULL, n);
  femu_ui_asset_kind_t kind = femu_ui_asset_resolve(input, count ? files : NULL, count, &index);
  if (count >= 1U && uip_eq(path + off, n - off, "a.b", 3U)) {
    assert(kind == FEMU_UI_ASSET_FILE && index == 0U);
  } else if (count >= 2U && uip_eq(path + off, n - off, "app", 3U)) {
    assert(kind == FEMU_UI_ASSET_FILE && index == 1U);
  } else {
    assert(kind == (refused || dot ? FEMU_UI_ASSET_NOT_FOUND : FEMU_UI_ASSET_INDEX));
    assert(index == SIZE_MAX);
  }
}
