#ifndef FEMU_PB_BINARY_H
#define FEMU_PB_BINARY_H
#include "pal.h"
#include <stdint.h>
#include <stdbool.h>

/* Descriptor type numbers follow FieldDescriptorProto.Type. */
uint64_t femu_pb_scalar(uint8_t type, uint64_t bits)
  _ensures(type == 8 ==> return <= 1)
  _ensures(type == 8 && bits == 0 ==> return == 0)
  _ensures(type == 8 && bits != 0 ==> return == 1)
  _ensures(type != 8 && type != 5 && type != 14 && type != 13 && type != 17 ==> return == bits);

#ifndef C2PULSE
typedef struct {
  uint64_t bits;
  uint32_t tag, start, end;
  uint8_t wire;
} femu_pb_atom;

/* Trusted zero-terminated field lists. Child indices are absolute and zero denotes a scalar. */
typedef struct {
  uint32_t tag, child;
  uint8_t kind, wire, group;
  bool repeated, packed, map;
} femu_pb_member;

/* Non-overlapping input and output. Returns the byte count, -1 for malformed input or -2 for a resource limit. */
int femu_pb_transcode(const femu_pb_member *schema, uint32_t root, uint8_t *data, uint32_t size,
                      uint8_t *out, uint32_t capacity);
int femu_pb_read_atom(uint8_t *data, uint32_t size, uint32_t pos, uint8_t packed_wire, femu_pb_atom *out);
#endif
#endif
