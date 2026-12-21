#ifndef FEMU_STORAGE_RESPONSE_SLOT_H
#define FEMU_STORAGE_RESPONSE_SLOT_H
#include "femu_wire.h"

/* The compatibility dispatcher starts at zero and writes at most three response headers. Its caller owns the array. */
static inline void push_extra_hdr(_out femu_http_header_t *slot, size_t *count, femu_slice_t name, femu_slice_t value)
  _requires(*count < 3)
  _ensures((_specint)*count == (_specint)_old(*count) + 1 && *count <= 3)
  _ensures(slot->name.ptr == name.ptr && slot->name.len == name.len)
  _ensures(slot->value.ptr == value.ptr && slot->value.len == value.len)
{
  *slot = (femu_http_header_t){name, value};
  (*count)++;
}

#endif
