#ifndef FEMU_UI_LABELS_H
#define FEMU_UI_LABELS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The proof identifies each literal by its bytes, including the terminating NUL. */
#define FEMU_UI_LITERAL(...) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))

static inline const char *femu_ui_reason(uint16_t status)
  _ensures(status == 200 ==> return == FEMU_UI_LITERAL(79y :: 75y :: 0y :: []))
  _ensures(status == 400 ==> return == FEMU_UI_LITERAL(66y :: 97y :: 100y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 0y :: []))
  _ensures(status == 403 ==> return == FEMU_UI_LITERAL(70y :: 111y :: 114y :: 98y :: 105y :: 100y :: 100y :: 101y :: 110y :: 0y :: []))
  _ensures(status == 404 ==> return == FEMU_UI_LITERAL(78y :: 111y :: 116y :: 32y :: 70y :: 111y :: 117y :: 110y :: 100y :: 0y :: []))
  _ensures(status == 405 ==> return == FEMU_UI_LITERAL(77y :: 101y :: 116y :: 104y :: 111y :: 100y :: 32y :: 78y :: 111y :: 116y :: 32y :: 65y :: 108y :: 108y :: 111y :: 119y :: 101y :: 100y :: 0y :: []))
  _ensures(status == 409 ==> return == FEMU_UI_LITERAL(67y :: 111y :: 110y :: 102y :: 108y :: 105y :: 99y :: 116y :: 0y :: []))
  _ensures(status == 413 ==> return == FEMU_UI_LITERAL(80y :: 97y :: 121y :: 108y :: 111y :: 97y :: 100y :: 32y :: 84y :: 111y :: 111y :: 32y :: 76y :: 97y :: 114y :: 103y :: 101y :: 0y :: []))
  _ensures(status == 429 ==> return == FEMU_UI_LITERAL(84y :: 111y :: 111y :: 32y :: 77y :: 97y :: 110y :: 121y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 115y :: 0y :: []))
  _ensures(status == 500 ==> return == FEMU_UI_LITERAL(73y :: 110y :: 116y :: 101y :: 114y :: 110y :: 97y :: 108y :: 32y :: 83y :: 101y :: 114y :: 118y :: 101y :: 114y :: 32y :: 69y :: 114y :: 114y :: 111y :: 114y :: 0y :: []))
  _ensures(status == 501 ==> return == FEMU_UI_LITERAL(78y :: 111y :: 116y :: 32y :: 73y :: 109y :: 112y :: 108y :: 101y :: 109y :: 101y :: 110y :: 116y :: 101y :: 100y :: 0y :: []))
  _ensures(status == 502 ==> return == FEMU_UI_LITERAL(66y :: 97y :: 100y :: 32y :: 71y :: 97y :: 116y :: 101y :: 119y :: 97y :: 121y :: 0y :: []))
  _ensures(status == 503 ==> return == FEMU_UI_LITERAL(83y :: 101y :: 114y :: 118y :: 105y :: 99y :: 101y :: 32y :: 85y :: 110y :: 97y :: 118y :: 97y :: 105y :: 108y :: 97y :: 98y :: 108y :: 101y :: 0y :: []))
  _ensures((status != 200 && status != 400 && status != 403 && status != 404 && status != 405 && status != 409 && status != 413 && status != 429 && status != 500 && status != 501 && status != 502 && status != 503) ==> return == FEMU_UI_LITERAL(71y :: 97y :: 116y :: 101y :: 119y :: 97y :: 121y :: 32y :: 84y :: 105y :: 109y :: 101y :: 111y :: 117y :: 116y :: 0y :: []))
{
  switch (status) {
    case 200U: return "OK";
    case 400U: return "Bad Request";
    case 403U: return "Forbidden";
    case 404U: return "Not Found";
    case 405U: return "Method Not Allowed";
    case 409U: return "Conflict";
    case 413U: return "Payload Too Large";
    case 429U: return "Too Many Requests";
    case 500U: return "Internal Server Error";
    case 501U: return "Not Implemented";
    case 502U: return "Bad Gateway";
    case 503U: return "Service Unavailable";
    default: return "Gateway Timeout"; /* 504, the last of them */
  }
}

static inline const char *femu_ui_appcheck_mode(uint32_t mode)
  _ensures(mode == 2 ==> return == FEMU_UI_LITERAL(101y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 100y :: 0y :: []))
  _ensures(mode == 1 ==> return == FEMU_UI_LITERAL(117y :: 110y :: 101y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 100y :: 0y :: []))
  _ensures((mode != 1 && mode != 2) ==> return == FEMU_UI_LITERAL(111y :: 102y :: 102y :: 0y :: []))
{
  if (mode == 2U) return "enforced";
  if (mode == 1U) return "unenforced";
  return "off";
}

static inline const char *femu_ui_bucket_setting(uint32_t setting)
  _ensures(setting == 2 ==> return == FEMU_UI_LITERAL(97y :: 112y :: 112y :: 115y :: 112y :: 111y :: 116y :: 46y :: 99y :: 111y :: 109y :: 0y :: []))
  _ensures(setting == 1 ==> return == FEMU_UI_LITERAL(102y :: 105y :: 114y :: 101y :: 98y :: 97y :: 115y :: 101y :: 115y :: 116y :: 111y :: 114y :: 97y :: 103y :: 101y :: 46y :: 97y :: 112y :: 112y :: 0y :: []))
  _ensures((setting != 1 && setting != 2) ==> return == FEMU_UI_LITERAL(98y :: 111y :: 116y :: 104y :: 0y :: []))
{
  if (setting == 2U) return "appspot.com";
  if (setting == 1U) return "firebasestorage.app";
  return "both";
}

static inline const char *femu_ui_missing_indexes(bool emulator, bool refuse)
  _ensures(emulator ==> return == FEMU_UI_LITERAL(97y :: 115y :: 115y :: 117y :: 109y :: 101y :: 0y :: []))
  _ensures((!emulator && refuse) ==> return == FEMU_UI_LITERAL(114y :: 101y :: 102y :: 117y :: 115y :: 101y :: 0y :: []))
  _ensures((!emulator && !refuse) ==> return == FEMU_UI_LITERAL(114y :: 101y :: 112y :: 111y :: 114y :: 116y :: 0y :: []))
{
  if (emulator) return "assume";
  if (refuse) return "refuse";
  return "report";
}

static inline const char *femu_ui_console_limit(uint32_t kind)
  _ensures(kind == 2 ==> return == FEMU_UI_LITERAL(66y :: 65y :: 68y :: 95y :: 71y :: 65y :: 84y :: 69y :: 87y :: 65y :: 89y :: 32y :: 58y :: 32y :: 80y :: 117y :: 98y :: 47y :: 83y :: 117y :: 98y :: 32y :: 114y :: 101y :: 115y :: 112y :: 111y :: 110y :: 115y :: 101y :: 32y :: 101y :: 120y :: 99y :: 101y :: 101y :: 100y :: 115y :: 32y :: 99y :: 111y :: 110y :: 115y :: 111y :: 108y :: 101y :: 32y :: 108y :: 105y :: 109y :: 105y :: 116y :: 0y :: []))
  _ensures((kind == 3 || kind == 4) ==> return == FEMU_UI_LITERAL(68y :: 97y :: 116y :: 97y :: 98y :: 97y :: 115y :: 101y :: 32y :: 114y :: 101y :: 115y :: 112y :: 111y :: 110y :: 115y :: 101y :: 32y :: 101y :: 120y :: 99y :: 101y :: 101y :: 100y :: 115y :: 32y :: 116y :: 104y :: 101y :: 32y :: 99y :: 111y :: 110y :: 115y :: 111y :: 108y :: 101y :: 32y :: 108y :: 105y :: 109y :: 105y :: 116y :: 0y :: []))
  _ensures((kind != 2 && kind != 3 && kind != 4) ==> return == NULL)
{
  if (kind == 2U) return "BAD_GATEWAY : Pub/Sub response exceeds console limit";
  if (kind == 3U || kind == 4U) return "Database response exceeds the console limit";
  return NULL;
}

#undef FEMU_UI_LITERAL

#endif
