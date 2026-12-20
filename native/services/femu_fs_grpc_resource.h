#ifndef FEMU_FS_GRPC_RESOURCE_H
#define FEMU_FS_GRPC_RESOURCE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* PAL group: femu_fs_grpc_names */

/* The same resource kind controls the rejection text, the number of required segments and the route prefix. */
static inline const char *ga_noun(uint32_t kind)
  _ensures((kind == 0) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 0y :: []))))
  _ensures((kind == 1) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 97y :: 116y :: 97y :: 98y :: 97y :: 115y :: 101y :: 0y :: []))))
  _ensures((kind == 2) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 111y :: 108y :: 108y :: 101y :: 99y :: 116y :: 105y :: 111y :: 110y :: 32y :: 103y :: 114y :: 111y :: 117y :: 112y :: 0y :: []))))
  _ensures((kind == 3) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 110y :: 100y :: 101y :: 120y :: 0y :: []))))
  _ensures((kind == 4) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (102y :: 105y :: 101y :: 108y :: 100y :: 0y :: []))))
  _ensures((kind == 5) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 115y :: 101y :: 114y :: 32y :: 99y :: 114y :: 101y :: 100y :: 101y :: 110y :: 116y :: 105y :: 97y :: 108y :: 115y :: 0y :: []))))
  _ensures(!((kind == 0) || (kind == 1) || (kind == 2) || (kind == 3) || (kind == 4) || (kind == 5)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 112y :: 101y :: 114y :: 97y :: 116y :: 105y :: 111y :: 110y :: 0y :: []))))
{
  if (kind == 0) return "project";
  if (kind == 1) return "database";
  if (kind == 2) return "collection group";
  if (kind == 3) return "index";
  if (kind == 4) return "field";
  if (kind == 5) return "user credentials";
  return "operation";
}

/* Credential names are checked through the last identifier. Only their database prefix reaches the REST adapter. */
static inline size_t femu_fs_grpc_shape(uint32_t kind, _out size_t *visible)
  _ensures(return == (kind == 0 ? 2 : kind == 1 ? 4 : (kind == 3 || kind == 4) ? 8 : 6))
  _ensures(*visible == (kind == 5 ? 4 : return) && *visible <= return)
{
  if (kind == 0U) {
    *visible = 2U;
    return 2U;
  }
  if (kind == 1U) {
    *visible = 4U;
    return 4U;
  }
  if (kind == 3U || kind == 4U) {
    *visible = 8U;
    return 8U;
  }
  *visible = kind == 5U ? 4U : 6U;
  return 6U;
}

/* At even offsets the collection is fixed. Odd offsets must hold an identifier. */
static inline const char *femu_fs_grpc_segment(uint32_t kind, size_t at)
  _ensures((at == 0) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (112y :: 114y :: 111y :: 106y :: 101y :: 99y :: 116y :: 115y :: 0y :: []))))
  _ensures((at == 2) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (100y :: 97y :: 116y :: 97y :: 98y :: 97y :: 115y :: 101y :: 115y :: 0y :: []))))
  _ensures((at == 4 && kind >= 2 && kind <= 4) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (99y :: 111y :: 108y :: 108y :: 101y :: 99y :: 116y :: 105y :: 111y :: 110y :: 71y :: 114y :: 111y :: 117y :: 112y :: 115y :: 0y :: []))))
  _ensures((at == 4 && kind == 5) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (117y :: 115y :: 101y :: 114y :: 67y :: 114y :: 101y :: 100y :: 115y :: 0y :: []))))
  _ensures((at == 4 && (kind < 2 || kind > 5)) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (111y :: 112y :: 101y :: 114y :: 97y :: 116y :: 105y :: 111y :: 110y :: 115y :: 0y :: []))))
  _ensures((at == 6 && kind == 3) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (105y :: 110y :: 100y :: 101y :: 120y :: 101y :: 115y :: 0y :: []))))
  _ensures((at == 6 && kind == 4) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (102y :: 105y :: 101y :: 108y :: 100y :: 115y :: 0y :: []))))
  _ensures(!((at == 0) || (at == 2) || (at == 4 && kind >= 2 && kind <= 4) || (at == 4 && kind == 5) || (at == 4 && (kind < 2 || kind > 5)) || (at == 6 && kind == 3) || (at == 6 && kind == 4)) ==> return == NULL)
{
  if (at == 0) return "projects";
  if (at == 2) return "databases";
  if (at == 4 && kind >= 2 && kind <= 4) return "collectionGroups";
  if (at == 4 && kind == 5) return "userCreds";
  if (at == 4 && (kind < 2 || kind > 5)) return "operations";
  if (at == 6 && kind == 3) return "indexes";
  if (at == 6 && kind == 4) return "fields";
  return NULL;
}

/* PAL group: femu_fs_grpc_route */

/* A path segment retains UTF-8 bytes. Escape only the bytes that affect REST routing. */
static inline bool ga_routing_safe(uint8_t c)
  _ensures(return == (c != 37 && c != 63 && c != 35 && c != 58 && c != 92 && c != 32))
{
  return c != '%' && c != '?' && c != '#' && c != ':' && c != 92U && c != ' ';
}

/* An underscore is consumed without output. Only the immediately following lowercase byte changes case. */
static inline uint32_t femu_fs_grpc_mask_step(uint8_t c, bool upper)
  _ensures(return == (c == 95 ? 256 : (upper && c >= 97 && c <= 122) ? (uint32_t)c - 32 : (uint32_t)c))
  _ensures(return <= 256)
{
  if (c == '_') return 256U;
  if (upper && c >= 'a' && c <= 'z') return (uint32_t)c - 32U;
  return c;
}

/* Return the slash after a leading slash and service name, or len if this is not a gRPC method path. */
static inline size_t femu_fs_grpc_service_end(_array const uint8_t *path, size_t len)
  _requires(len <= path._length)
  _ensures(return <= len && (return == len || (return > 0 && path[0] == 47 && path[return] == 47)))
  _ensures((len > 0 && path[0] == 47) ==> _forall(size_t j, (j > 0 && j < return) ==> path[j] != 47))
{
  if (len < 2U || path[0] != '/') return len;
  size_t i = 1U;
  while (i < len)
    _invariant(1 <= i && i <= len && len <= path._length && path[0] == 47)
    _invariant(_forall(size_t j, (0 < j && j < i) ==> path[j] != 47))
    _decreases(len - i)
  {
    if (path[i] == '/') return i;
    i++;
  }
  return len;
}

/* Validation of a nested name holder precedes the required-field check. */
static inline uint32_t femu_fs_grpc_holder(bool parsed, bool present, uint32_t wire, bool well_formed, bool required)
  _ensures(return == ((!parsed || (present && (wire != 2 || !well_formed))) ? 1 : (!present && required) ? 2 : 0))
{
  if (!parsed || (present && (wire != 2U || !well_formed))) return 1U;
  return !present && required ? 2U : 0U;
}

/* A missing optional field is allowed. Present names and request bodies are length-delimited. */
static inline bool femu_fs_grpc_embedded(bool parsed, bool present, uint32_t wire)
  _ensures(return == (parsed && (!present || wire == 2)))
{
  return parsed && (!present || wire == 2U);
}

/* A request parameter is absent (0), a string (1), a mask (2), an integer (3), true (4), or malformed (5). */
static inline uint32_t femu_fs_grpc_param(uint32_t kind, bool present, uint32_t wire, bool always, uint64_t value)
  _ensures(return == ((present && (((kind == 0 || kind == 9) && wire != 2) || ((kind == 1 || kind == 2) && wire != 0))) ? 5 :
                      (kind == 0 && present) ? 1 : (kind == 9 && present) ? 2 : (kind == 2 && (present || always)) ? 3 :
                      (kind == 1 && present && value != 0) ? 4 : 0))
{
  if (present && (kind == 0U || kind == 9U)) {
    if (wire != 2U) return 5U;
    return kind == 0U ? 1U : 2U;
  }
  if (present && (kind == 1U || kind == 2U) && wire != 0U) return 5U;
  if (kind == 2U && (present || always)) return 3U;
  if (kind == 1U && present && value != 0U) return 4U;
  return 0U;
}

/* A terminating byte must fit in the destination arena even when the payload is empty. */
static inline size_t femu_fs_grpc_text_size(size_t len, size_t most)
  _ensures((_specint)return == (len >= most ? 0 : (_specint)len + 1))
  _ensures(return <= most)
{
  return len >= most ? 0U : len + 1U;
}

#endif
