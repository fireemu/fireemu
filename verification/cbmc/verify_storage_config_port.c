#include <assert.h>

#include "femu_firebase_json.c"
#include "femu_config_port_source.h"

_Bool nondet_bool(void);
uint16_t nondet_port(void);

/* Each source can name any port, including zero. Only an absent port at every level selects the default. */
void proof_storage_config_port(void) {
  femu_firebase_json_t fb;
  fb.has_storage_port = nondet_bool();
  fb.storage_port = nondet_port();
  bool canonical = nondet_bool(), flag = nondet_bool();
  uint16_t canonical_port = nondet_port(), flag_port = nondet_port();
  bool enabled = canonical;
  uint16_t selected = canonical_port;
  femu_firebase_json_storage_port(&fb, false, 0U, &enabled, &selected);
  uint32_t source = femu_config_port_source(canonical, fb.has_storage_port);
  uint16_t fallback = nondet_port();
  uint16_t before = canonical ? canonical_port : fallback;
  uint16_t overlaid = femu_config_overlay_port(before, fb.has_storage_port, fb.storage_port);
  assert(overlaid == (source == FEMU_PORT_CANONICAL ? canonical_port :
                      source == FEMU_PORT_DEFAULT ? fallback : fb.storage_port));
  assert(enabled);
  assert((source == FEMU_PORT_DEFAULT) == (!canonical && !fb.has_storage_port));
  assert((source == FEMU_PORT_CANONICAL) == (canonical && !fb.has_storage_port));
  assert((source == FEMU_PORT_FIREBASE) == (fb.has_storage_port && !canonical));
  assert((source == FEMU_PORT_SHADOWED) == (fb.has_storage_port && canonical));
  assert(selected == (source == FEMU_PORT_DEFAULT ? 9199U : source == FEMU_PORT_CANONICAL ? canonical_port : fb.storage_port));

  bool dedicated = canonical;
  uint16_t port = canonical_port;
  femu_firebase_json_storage_port(&fb, flag, flag_port, &dedicated, &port);
  assert(dedicated);
  if (flag) assert(port == flag_port);
  else if (fb.has_storage_port) assert(port == fb.storage_port);
  else if (canonical) assert(port == canonical_port);
  else assert(port == 9199U);
}
