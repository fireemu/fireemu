#ifndef FEMU_PRODUCT_STREAM_POLICY_H
#define FEMU_PRODUCT_STREAM_POLICY_H

#include <stdbool.h>
#include "pal.h"

typedef enum {
  FEMU_PRODUCT_STREAM_CONNECTION_DEFAULT,
  FEMU_PRODUCT_STREAM_CONNECTION_CLOSE,
  FEMU_PRODUCT_STREAM_CONNECTION_IMPLICIT,
} femu_product_stream_connection_t;

/* An HTTP/1.0 stream is close-delimited, and a request for closure cannot become persistent. */
static inline femu_product_stream_connection_t femu_product_stream_policy(bool http10, bool request_keep_alive,
                                                                         femu_product_stream_connection_t policy)
  _ensures((http10 || !request_keep_alive) ==> return == FEMU_PRODUCT_STREAM_CONNECTION_CLOSE)
  _ensures(!http10 && request_keep_alive ==> return == policy)
{
  if (http10 || !request_keep_alive) return FEMU_PRODUCT_STREAM_CONNECTION_CLOSE;
  return policy;
}

#endif
