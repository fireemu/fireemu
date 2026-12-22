/* Stream connection policy at the production HTTP head/transport boundary. */
#include <assert.h>

#include "../../native/io/femu_product_stream_policy.h"

bool nondet_bool(void);
unsigned nondet_unsigned(void);

void proof_product_initial_stream_policy(void) {
  bool http10 = nondet_bool(), wants_keep_alive = nondet_bool();
  unsigned requested = nondet_unsigned();
  __CPROVER_assume(requested <= FEMU_PRODUCT_STREAM_CONNECTION_IMPLICIT);
  femu_product_stream_connection_t result =
      femu_product_stream_policy(http10, wants_keep_alive, (femu_product_stream_connection_t)requested);

  /* Both the Connection header and post-entity persistence consume this same result. */
  bool closes = result == FEMU_PRODUCT_STREAM_CONNECTION_CLOSE;
  bool omits_header = result == FEMU_PRODUCT_STREAM_CONNECTION_IMPLICIT;
  assert(closes == (http10 || !wants_keep_alive || requested == FEMU_PRODUCT_STREAM_CONNECTION_CLOSE));
  assert(omits_header == (!closes && requested == FEMU_PRODUCT_STREAM_CONNECTION_IMPLICIT));
  if (!closes && !omits_header) assert(result == FEMU_PRODUCT_STREAM_CONNECTION_DEFAULT);
#ifdef FEMU_SSE_CBMC_REACH
  if (!http10 && wants_keep_alive && requested == FEMU_PRODUCT_STREAM_CONNECTION_CLOSE) {
    assert(false); /* The close override for an otherwise persistent connection is reachable. */
  }
#endif
}
