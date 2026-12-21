#ifndef FEMU_REPORT_TEXT_H
#define FEMU_REPORT_TEXT_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* The contract names the literal's bytes, including its NUL. */
#define FEMU_REPORT_LITERAL(bytes) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (bytes :: 0y :: [])))

static inline const char *femu_report_boolean(bool value)
  _ensures((value) ==> return == FEMU_REPORT_LITERAL(116y :: 114y :: 117y :: 101y))
  _ensures((!(value)) ==> return == FEMU_REPORT_LITERAL(102y :: 97y :: 108y :: 115y :: 101y))
{
  if (value) return "true";
  return "false";
}

static inline const char *femu_report_method(uint32_t method)
  _ensures((method == 0) ==> return == FEMU_REPORT_LITERAL(103y :: 101y :: 116y))
  _ensures((method == 1) ==> return == FEMU_REPORT_LITERAL(108y :: 105y :: 115y :: 116y))
  _ensures((method == 2) ==> return == FEMU_REPORT_LITERAL(99y :: 114y :: 101y :: 97y :: 116y :: 101y))
  _ensures((method == 3) ==> return == FEMU_REPORT_LITERAL(117y :: 112y :: 100y :: 97y :: 116y :: 101y))
  _ensures((method == 4) ==> return == FEMU_REPORT_LITERAL(100y :: 101y :: 108y :: 101y :: 116y :: 101y))
  _ensures((!(method == 0) && !(method == 1) && !(method == 2) && !(method == 3) && !(method == 4)) ==> return == FEMU_REPORT_LITERAL(117y :: 110y :: 107y :: 110y :: 111y :: 119y :: 110y))
{
  if (method == 0) return "get";
  if (method == 1) return "list";
  if (method == 2) return "create";
  if (method == 3) return "update";
  if (method == 4) return "delete";
  return "unknown";
}

static inline const char *femu_report_reason(uint16_t status)
  _ensures((status == 200) ==> return == FEMU_REPORT_LITERAL(79y :: 75y))
  _ensures((status == 400) ==> return == FEMU_REPORT_LITERAL(66y :: 97y :: 100y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y))
  _ensures((status == 404) ==> return == FEMU_REPORT_LITERAL(78y :: 111y :: 116y :: 32y :: 70y :: 111y :: 117y :: 110y :: 100y))
  _ensures((status == 409) ==> return == FEMU_REPORT_LITERAL(67y :: 111y :: 110y :: 102y :: 108y :: 105y :: 99y :: 116y))
  _ensures((!(status == 200) && !(status == 400) && !(status == 404) && !(status == 409)) ==> return == FEMU_REPORT_LITERAL(73y :: 110y :: 116y :: 101y :: 114y :: 110y :: 97y :: 108y :: 32y :: 83y :: 101y :: 114y :: 118y :: 101y :: 114y :: 32y :: 69y :: 114y :: 114y :: 111y :: 114y))
{
  if (status == 200) return "OK";
  if (status == 400) return "Bad Request";
  if (status == 404) return "Not Found";
  if (status == 409) return "Conflict";
  return "Internal Server Error";
}

static inline const char *femu_pretty_replacement(uint8_t c, bool script)
  _ensures((c == 60 && script) ==> return == FEMU_REPORT_LITERAL(92y :: 117y :: 48y :: 48y :: 51y :: 99y))
  _ensures((c == 62 && script) ==> return == FEMU_REPORT_LITERAL(92y :: 117y :: 48y :: 48y :: 51y :: 101y))
  _ensures((c != 60 && c != 62 && script) ==> return == FEMU_REPORT_LITERAL(92y :: 117y :: 48y :: 48y :: 50y :: 54y))
  _ensures((c == 60 && !script) ==> return == FEMU_REPORT_LITERAL(38y :: 108y :: 116y :: 59y))
  _ensures((c == 62 && !script) ==> return == FEMU_REPORT_LITERAL(38y :: 103y :: 116y :: 59y))
  _ensures((!(c == 60 && script) && !(c == 62 && script) && !(c != 60 && c != 62 && script) && !(c == 60 && !script) && !(c == 62 && !script)) ==> return == FEMU_REPORT_LITERAL(38y :: 97y :: 109y :: 112y :: 59y))
{
  if (c == 60 && script) return "\\u003c";
  if (c == 62 && script) return "\\u003e";
  if (c != 60 && c != 62 && script) return "\\u0026";
  if (c == 60 && !script) return "&lt;";
  if (c == 62 && !script) return "&gt;";
  return "&amp;";
}

#undef FEMU_REPORT_LITERAL
#endif
