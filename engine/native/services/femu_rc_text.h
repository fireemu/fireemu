#ifndef FEMU_RC_TEXT_H
#define FEMU_RC_TEXT_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* The contract names the literal's bytes, including its NUL. */
#define FEMU_RC_LITERAL(bytes) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (bytes :: 0y :: [])))

static inline const char *femu_rc_reason(uint16_t code)
  _ensures((code == 401) ==> return == FEMU_RC_LITERAL(85y :: 110y :: 97y :: 117y :: 116y :: 104y :: 111y :: 114y :: 105y :: 122y :: 101y :: 100y))
  _ensures((code == 404) ==> return == FEMU_RC_LITERAL(78y :: 111y :: 116y :: 32y :: 70y :: 111y :: 117y :: 110y :: 100y))
  _ensures((code == 405) ==> return == FEMU_RC_LITERAL(77y :: 101y :: 116y :: 104y :: 111y :: 100y :: 32y :: 78y :: 111y :: 116y :: 32y :: 65y :: 108y :: 108y :: 111y :: 119y :: 101y :: 100y))
  _ensures((code == 413) ==> return == FEMU_RC_LITERAL(80y :: 97y :: 121y :: 108y :: 111y :: 97y :: 100y :: 32y :: 84y :: 111y :: 111y :: 32y :: 76y :: 97y :: 114y :: 103y :: 101y))
  _ensures((code == 412) ==> return == FEMU_RC_LITERAL(80y :: 114y :: 101y :: 99y :: 111y :: 110y :: 100y :: 105y :: 116y :: 105y :: 111y :: 110y :: 32y :: 70y :: 97y :: 105y :: 108y :: 101y :: 100y))
  _ensures((code == 429) ==> return == FEMU_RC_LITERAL(84y :: 111y :: 111y :: 32y :: 77y :: 97y :: 110y :: 121y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 115y))
  _ensures((code == 503) ==> return == FEMU_RC_LITERAL(83y :: 101y :: 114y :: 118y :: 105y :: 99y :: 101y :: 32y :: 85y :: 110y :: 97y :: 118y :: 97y :: 105y :: 108y :: 97y :: 98y :: 108y :: 101y))
  _ensures((!(code == 401) && !(code == 404) && !(code == 405) && !(code == 413) && !(code == 412) && !(code == 429) && !(code == 503)) ==> return == FEMU_RC_LITERAL(66y :: 97y :: 100y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y))
{
  if (code == 401) return "Unauthorized";
  if (code == 404) return "Not Found";
  if (code == 405) return "Method Not Allowed";
  if (code == 413) return "Payload Too Large";
  if (code == 412) return "Precondition Failed";
  if (code == 429) return "Too Many Requests";
  if (code == 503) return "Service Unavailable";
  return "Bad Request";
}

static inline const char *femu_rc_update_type(uint64_t source, bool forced)
  _ensures((source != 0) ==> return == FEMU_RC_LITERAL(82y :: 79y :: 76y :: 76y :: 66y :: 65y :: 67y :: 75y))
  _ensures((source == 0 && forced) ==> return == FEMU_RC_LITERAL(70y :: 79y :: 82y :: 67y :: 69y :: 68y :: 95y :: 85y :: 80y :: 68y :: 65y :: 84y :: 69y))
  _ensures((!(source != 0) && !(source == 0 && forced)) ==> return == FEMU_RC_LITERAL(73y :: 78y :: 67y :: 82y :: 69y :: 77y :: 69y :: 78y :: 84y :: 65y :: 76y :: 95y :: 85y :: 80y :: 68y :: 65y :: 84y :: 69y))
{
  if (source != 0) return "ROLLBACK";
  if (source == 0 && forced) return "FORCED_UPDATE";
  return "INCREMENTAL_UPDATE";
}

static inline const char *femu_rc_percent_message(uint32_t problem)
  _ensures((problem == 1) ==> return == FEMU_RC_LITERAL(80y :: 101y :: 114y :: 99y :: 101y :: 110y :: 116y :: 32y :: 118y :: 97y :: 108y :: 117y :: 101y :: 32y :: 99y :: 97y :: 110y :: 110y :: 111y :: 116y :: 32y :: 98y :: 101y :: 32y :: 110y :: 101y :: 103y :: 97y :: 116y :: 105y :: 118y :: 101y))
  _ensures((problem == 2) ==> return == FEMU_RC_LITERAL(65y :: 32y :: 112y :: 101y :: 114y :: 99y :: 101y :: 110y :: 116y :: 32y :: 118y :: 97y :: 108y :: 117y :: 101y :: 32y :: 105y :: 115y :: 32y :: 111y :: 117y :: 116y :: 32y :: 111y :: 102y :: 32y :: 114y :: 97y :: 110y :: 103y :: 101y))
  _ensures((!(problem == 1) && !(problem == 2)) ==> return == FEMU_RC_LITERAL(65y :: 32y :: 112y :: 101y :: 114y :: 99y :: 101y :: 110y :: 116y :: 32y :: 118y :: 97y :: 108y :: 117y :: 101y :: 32y :: 104y :: 97y :: 115y :: 32y :: 109y :: 111y :: 114y :: 101y :: 32y :: 116y :: 104y :: 97y :: 110y :: 32y :: 54y :: 32y :: 115y :: 105y :: 103y :: 110y :: 105y :: 102y :: 105y :: 99y :: 97y :: 110y :: 116y :: 32y :: 100y :: 105y :: 103y :: 105y :: 116y :: 115y :: 32y :: 97y :: 102y :: 116y :: 101y :: 114y :: 32y :: 116y :: 104y :: 101y :: 32y :: 100y :: 101y :: 99y :: 105y :: 109y :: 97y :: 108y :: 32y :: 112y :: 111y :: 105y :: 110y :: 116y))
{
  if (problem == 1) return "Percent value cannot be negative";
  if (problem == 2) return "A percent value is out of range";
  return "A percent value has more than 6 significant digits after the decimal point";
}

#undef FEMU_RC_LITERAL
#endif
