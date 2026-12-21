#ifndef FEMU_STORAGE_ROUTE_GATE_H
#define FEMU_STORAGE_ROUTE_GATE_H
#include "femu_slice.h"

typedef struct {
  int surface;
  femu_slice_t bucket, dst;
  bool writes;
} se_route_gate_t;

/* A route records both borrowed bucket names for the strict checks after App Check. */
static inline void se_gate(_out se_route_gate_t *gate, int surface, femu_slice_t bucket, femu_slice_t dst, bool writes)
  _ensures(gate->surface == surface && gate->writes == writes)
  _ensures(gate->bucket.ptr == bucket.ptr && gate->bucket.len == bucket.len)
  _ensures(gate->dst.ptr == dst.ptr && gate->dst.len == dst.len)
{
  *gate = (se_route_gate_t){surface, bucket, dst, writes};
}

#endif
