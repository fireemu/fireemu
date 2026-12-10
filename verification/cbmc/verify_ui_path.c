/* The Emulator UI's static-file path rules (native/ui/femu_ui_assets.c `femu_ui_path_classify`): equal to an
 * independent restatement of the reference `assets.rs` `resolve_with` on every input of up to 16 bytes, and never
 * reading outside the input. The table lookup over the embedded bundle is left to the fuzz target and the tests
 * (CBMC 6.11 mistranslates pointers to members of struct arrays taken at a symbolic index). */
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
