#include <assert.h>

#include "femu_config_port_source.h"
#define C2PULSE
#include "femu_functions_runtime.c"

bool nondet_bool(void);
uint16_t nondet_u16(void);

void proof_fn_selected_hosts(void) {
  const bool auth_disabled = nondet_bool();
  const uint16_t http = nondet_u16();
  const uint16_t firestore = nondet_u16();
  const uint16_t storage = femu_fn_worker_storage_port(nondet_bool(), nondet_u16(), firestore);
  const uint16_t auth = femu_selected_port(auth_disabled, http);
  assert(auth_disabled ? auth == 0U : auth == http);

  const bool firestore_key = nondet_bool();
  const bool storage_key = nondet_bool();
  const bool keep = femu_fn_worker_keep_dotenv_host(firestore_key, firestore, storage_key, storage);
  assert(keep == !((firestore_key && firestore != 0U) || (storage_key && storage != 0U)));
  assert(femu_fn_worker_keep_dotenv_host(true, firestore, false, storage) == (firestore == 0U));
  assert(femu_fn_worker_keep_dotenv_host(false, firestore, true, storage) == (storage == 0U));
  assert(femu_fn_worker_keep_dotenv_host(false, firestore, false, storage));
}
