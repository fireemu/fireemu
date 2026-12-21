#ifndef FEMU_CONN_REF_H
#define FEMU_CONN_REF_H

#include <stdint.h>

typedef struct {
  uint32_t index;
  uint64_t gen;
} femu_conn_ref_t;

#endif
