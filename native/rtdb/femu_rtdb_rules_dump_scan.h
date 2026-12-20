#ifndef FEMU_RTDB_RULES_DUMP_SCAN_H
#define FEMU_RTDB_RULES_DUMP_SCAN_H

#include <stdbool.h>
#include <stdint.h>
#include "pal.h"

/* The static checker and the diagnostic dump must use exactly the same operator spelling. */
static inline const char *op_symbol(uint8_t op)
  _ensures(op == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (43y :: 0y :: []))))
  _ensures(op == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (45y :: 0y :: []))))
  _ensures(op == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (42y :: 0y :: []))))
  _ensures(op == 3 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (47y :: 0y :: []))))
  _ensures(op == 4 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (37y :: 0y :: []))))
  _ensures(op == 5 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (61y :: 61y :: 0y :: []))))
  _ensures(op == 6 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (33y :: 61y :: 0y :: []))))
  _ensures(op == 7 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (60y :: 0y :: []))))
  _ensures(op == 8 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (60y :: 61y :: 0y :: []))))
  _ensures(op == 9 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (62y :: 0y :: []))))
  _ensures(op == 10 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (62y :: 61y :: 0y :: []))))
  _ensures(op == 11 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (38y :: 38y :: 0y :: []))))
  _ensures(op == 12 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (124y :: 124y :: 0y :: []))))
  _ensures((op >= 13) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (0y :: []))))
{
  if (op == 0U) return "+";
  if (op == 1U) return "-";
  if (op == 2U) return "*";
  if (op == 3U) return "/";
  if (op == 4U) return "%";
  if (op == 5U) return "==";
  if (op == 6U) return "!=";
  if (op == 7U) return "<";
  if (op == 8U) return "<=";
  if (op == 9U) return ">";
  if (op == 10U) return ">=";
  if (op == 11U) return "&&";
  if (op == 12U) return "||";
  return "";
}

static inline const char *femu_rtdb_rules_level_name(uint32_t index)
  _ensures(index == 0 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (46y :: 114y :: 101y :: 97y :: 100y :: 61y :: 0y :: []))))
  _ensures(index == 1 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (46y :: 119y :: 114y :: 105y :: 116y :: 101y :: 61y :: 0y :: []))))
  _ensures(index == 2 ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (46y :: 118y :: 97y :: 108y :: 105y :: 100y :: 97y :: 116y :: 101y :: 61y :: 0y :: []))))
  _ensures((index >= 3) ==> return == ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (0y :: []))))
{
  if (index == 0U) return ".read=";
  if (index == 1U) return ".write=";
  if (index == 2U) return ".validate=";
  return "";
}

/* A type contributes one letter per occupied value bit. Method bits are rendered separately. */
static inline uint8_t femu_rtdb_rules_type_letter(uint32_t values, uint32_t bit)
  _requires(bit < 12)
  _ensures(((values & (1U << bit)) == 0) == (return == 0))
  _ensures((bit == 0 && (values & (1U << bit)) != 0) ==> return == 83)
  _ensures((bit == 1 && (values & (1U << bit)) != 0) ==> return == 78)
  _ensures((bit == 2 && (values & (1U << bit)) != 0) ==> return == 66)
  _ensures((bit == 3 && (values & (1U << bit)) != 0) ==> return == 48)
  _ensures((bit == 4 && (values & (1U << bit)) != 0) ==> return == 74)
  _ensures((bit == 5 && (values & (1U << bit)) != 0) ==> return == 69)
  _ensures((bit == 6 && (values & (1U << bit)) != 0) ==> return == 86)
  _ensures((bit == 7 && (values & (1U << bit)) != 0) ==> return == 68)
  _ensures((bit == 8 && (values & (1U << bit)) != 0) ==> return == 82)
  _ensures((bit == 9 && (values & (1U << bit)) != 0) ==> return == 81)
  _ensures((bit == 10 && (values & (1U << bit)) != 0) ==> return == 72)
  _ensures((bit == 11 && (values & (1U << bit)) != 0) ==> return == 79)
{
  if ((values & (1U << bit)) == 0U) return 0U;
  if (bit == 0U) return 'S';
  if (bit == 1U) return 'N';
  if (bit == 2U) return 'B';
  if (bit == 3U) return '0';
  if (bit == 4U) return 'J';
  if (bit == 5U) return 'E';
  if (bit == 6U) return 'V';
  if (bit == 7U) return 'D';
  if (bit == 8U) return 'R';
  if (bit == 9U) return 'Q';
  if (bit == 10U) return 'H';
  return 'O';
}

#define FEMU_RTDB_DUMP_OOM 0U
#define FEMU_RTDB_DUMP_TREE 1U
#define FEMU_RTDB_DUMP_ERROR 2U

static inline uint8_t femu_rtdb_rules_dump_mode(bool present, bool complete, bool accepted)
  _ensures(return == (!present || !complete ? 0 : accepted ? 1 : 2))
{
  if (!present || !complete) return FEMU_RTDB_DUMP_OOM;
  return accepted ? FEMU_RTDB_DUMP_TREE : FEMU_RTDB_DUMP_ERROR;
}

#endif
