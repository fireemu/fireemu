#include <assert.h>

#include "femu_firebase_json.c"

_Bool nondet_bool(void);
uint16_t nondet_port(void);

/* Each source can name any port, including zero. An absent port never opens a listener on its own. */
void proof_storage_config_port(void) {
  femu_firebase_json_t fb;
  fb.has_storage_port = nondet_bool();
  fb.storage_port = nondet_port();
  bool canonical = nondet_bool(), flag = nondet_bool();
  uint16_t canonical_port = nondet_port(), flag_port = nondet_port();
  bool dedicated = canonical;
  uint16_t port = canonical_port;
  femu_firebase_json_storage_port(&fb, flag, flag_port, &dedicated, &port);
  assert(dedicated == (canonical || fb.has_storage_port || flag));
  if (flag) assert(port == flag_port);
  else if (fb.has_storage_port) assert(port == fb.storage_port);
  else assert(port == canonical_port);
}
