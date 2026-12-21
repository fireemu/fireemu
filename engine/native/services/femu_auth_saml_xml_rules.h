#ifndef FEMU_AUTH_SAML_XML_RULES_H
#define FEMU_AUTH_SAML_XML_RULES_H
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "pal.h"

static inline bool sx_space(uint32_t c)
  _ensures(return == (c == 32 || c == 9 || c == 10 || c == 13))
{
  return c == 32U || c == 9U || c == 10U || c == 13U;
}

static inline bool sx_scalar(uint32_t c)
  _ensures(return == (c == 9 || c == 10 || c == 13 || (32 <= c && c <= 55295) ||
                      (57344 <= c && c <= 65533) || (65536 <= c && c <= 1114111)))
{
  return c == 9U || c == 10U || c == 13U || (32U <= c && c <= 55295U) ||
         (57344U <= c && c <= 65533U) || (65536U <= c && c <= 1114111U);
}

static inline bool sx_room(size_t used, size_t more)
  _ensures(return == (used <= 8388608 && more <= 8388608 - used))
{
  if (used > 8388608U) return false;
  return more <= 8388608U - used;
}

static inline bool sx_limits(size_t nodes, size_t depth, size_t declarations, size_t attributes)
  _ensures(return == (nodes <= 20000 && depth <= 64 && declarations <= 512 && attributes <= 8192))
{
  return nodes <= 20000U && depth <= 64U && declarations <= 512U && attributes <= 8192U;
}

static inline bool sx_name_byte(uint32_t c, bool first)
  _ensures(return == ((65 <= c && c <= 90) || (97 <= c && c <= 122) || c == 95 ||
                      (!first && ((48 <= c && c <= 57) || c == 45 || c == 46))))
{
  return (65U <= c && c <= 90U) || (97U <= c && c <= 122U) || c == 95U ||
         (!first && ((48U <= c && c <= 57U) || c == 45U || c == 46U));
}

static inline bool sx_searchable(uint32_t kind, size_t nodes)
  _ensures(return == (kind == 0 && nodes >= 1 && nodes <= 20000))
{
  return kind == 0U && nodes >= 1U && nodes <= 20000U;
}

static inline bool sx_xml_prefix(uint32_t x, uint32_t m, uint32_t l)
  _ensures(return == (x == 120 && m == 109 && l == 108))
{
  return x == 120U && m == 109U && l == 108U;
}

static inline bool sx_canonical_size(bool signed_info, size_t nodes)
  _ensures(return == (nodes <= 20000 && (!signed_info || nodes <= 128)))
{
  return nodes <= 20000U && (!signed_info || nodes <= 128U);
}

static inline uint32_t sx_escape_index(uint32_t c, bool attribute)
  _ensures(return <= 7)
  _ensures(return == (c == 38 ? 1 : c == 60 ? 2 : c == 62 && !attribute ? 3 : c == 34 && attribute ? 4 :
                      c == 9 && attribute ? 5 : c == 10 && attribute ? 6 : c == 13 ? 7 : 0))
{
  if (c == 38U) return 1U;
  if (c == 60U) return 2U;
  if (c == 62U && !attribute) return 3U;
  if (c == 34U && attribute) return 4U;
  if (c == 9U && attribute) return 5U;
  if (c == 10U && attribute) return 6U;
  if (c == 13U) return 7U;
  return 0U;
}
#endif
