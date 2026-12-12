#include <assert.h>

#include "femu_firebase_json.c"
#include "femu_config_port_source.h"

_Bool nondet_bool(void);
uint16_t nondet_port(void);

/* Each source can name any port, including zero. An absent port never opens a listener on its own. */
void proof_storage_config_port(void) {
  femu_firebase_json_t fb;
  fb.has_storage_port = nondet_bool();
  fb.storage_port = nondet_port();
  bool canonical = nondet_bool(), flag = nondet_bool();
  uint16_t canonical_port = nondet_port(), flag_port = nondet_port();
  bool enabled = canonical;
  uint16_t selected = canonical_port;
  femu_firebase_json_storage_port(&fb, false, 0U, &enabled, &selected);
  bool storage = nondet_bool();
  uint32_t source = femu_config_port_source(storage, canonical, fb.has_storage_port);
  assert((source == FEMU_PORT_SHARED) == (storage && !enabled));
  assert((source == FEMU_PORT_DEFAULT) == (!storage && !enabled));
  assert((source == FEMU_PORT_CANONICAL) == (canonical && !fb.has_storage_port));
  assert((source == FEMU_PORT_FIREBASE) == (fb.has_storage_port && !canonical));
  assert((source == FEMU_PORT_SHADOWED) == (fb.has_storage_port && canonical));
  if (enabled) assert(selected == (source == FEMU_PORT_CANONICAL ? canonical_port : fb.storage_port));

  bool dedicated = canonical;
  uint16_t port = canonical_port;
  femu_firebase_json_storage_port(&fb, flag, flag_port, &dedicated, &port);
  assert(dedicated == (canonical || fb.has_storage_port || flag));
  if (flag) assert(port == flag_port);
  else if (fb.has_storage_port) assert(port == fb.storage_port);
  else assert(port == canonical_port);
}
