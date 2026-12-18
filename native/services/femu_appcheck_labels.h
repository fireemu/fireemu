#ifndef FEMU_APPCHECK_LABELS_H
#define FEMU_APPCHECK_LABELS_H
#include <stdint.h>
#include "pal.h"

/* App Check's tables from a number to a fixed text, proved with PAL: each contract names the bytes of the text returned
 * for each input. femu_appcheck.c checks the numbers against the enums. */

/* The string literal with these bytes (its closing 0 included). */
#define FEMU_APPCHECK_LITERAL(...) /* written with ::, since a `;` ends a declaration for the lint */ \
  ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))

/* The metric label of a product (`femu_appcheck_service_t`). */
static inline const char *femu_appcheck_service_label(uint8_t service)
  /* auth */
  _ensures(service == 0 ==> return == FEMU_APPCHECK_LITERAL(97y :: 117y :: 116y :: 104y :: 0y :: []))
  /* firestore */
  _ensures(service == 1 ==> return == FEMU_APPCHECK_LITERAL(102y :: 105y :: 114y :: 101y :: 115y :: 116y :: 111y :: 114y :: 101y :: 0y :: []))
  /* storage */
  _ensures(service == 2 ==> return == FEMU_APPCHECK_LITERAL(115y :: 116y :: 111y :: 114y :: 97y :: 103y :: 101y :: 0y :: []))
  /* functions */
  _ensures(service == 3 ==> return == FEMU_APPCHECK_LITERAL(102y :: 117y :: 110y :: 99y :: 116y :: 105y :: 111y :: 110y :: 115y :: 0y :: []))
  /* app-check */
  _ensures(service == 4 ==> return == FEMU_APPCHECK_LITERAL(97y :: 112y :: 112y :: 45y :: 99y :: 104y :: 101y :: 99y :: 107y :: 0y :: []))
  /* unknown */
  _ensures((service != 0 && service != 1 && service != 2 && service != 3 && service != 4) ==>
           return == FEMU_APPCHECK_LITERAL(117y :: 110y :: 107y :: 110y :: 111y :: 119y :: 110y :: 0y :: []))
{
  if (service == 0U) return "auth";
  if (service == 1U) return "firestore";
  if (service == 2U) return "storage";
  if (service == 3U) return "functions";
  if (service == 4U) return "app-check";
  return "unknown";
}

/* The label of an enforcement mode (`femu_appcheck_mode_t`). */
static inline const char *femu_appcheck_mode_label(uint8_t mode)
  /* unenforced */
  _ensures(mode == 1 ==> return == FEMU_APPCHECK_LITERAL(117y :: 110y :: 101y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 100y :: 0y :: []))
  /* enforced */
  _ensures(mode == 2 ==> return == FEMU_APPCHECK_LITERAL(101y :: 110y :: 102y :: 111y :: 114y :: 99y :: 101y :: 100y :: 0y :: []))
  /* off */
  _ensures((mode != 1 && mode != 2) ==>
           return == FEMU_APPCHECK_LITERAL(111y :: 102y :: 102y :: 0y :: []))
{
  if (mode == 1U) return "unenforced";
  if (mode == 2U) return "enforced";
  return "off";
}

/* The label of a credential category (`femu_appcheck_category_t`). */
static inline const char *femu_appcheck_category_label(uint8_t category)
  /* bypass */
  _ensures(category == 0 ==> return == FEMU_APPCHECK_LITERAL(98y :: 121y :: 112y :: 97y :: 115y :: 115y :: 0y :: []))
  /* missing */
  _ensures(category == 1 ==> return == FEMU_APPCHECK_LITERAL(109y :: 105y :: 115y :: 115y :: 105y :: 110y :: 103y :: 0y :: []))
  /* valid */
  _ensures(category == 2 ==> return == FEMU_APPCHECK_LITERAL(118y :: 97y :: 108y :: 105y :: 100y :: 0y :: []))
  /* invalid */
  _ensures((category != 0 && category != 1 && category != 2) ==>
           return == FEMU_APPCHECK_LITERAL(105y :: 110y :: 118y :: 97y :: 108y :: 105y :: 100y :: 0y :: []))
{
  if (category == 0U) return "bypass";
  if (category == 1U) return "missing";
  if (category == 2U) return "valid";
  return "invalid";
}

/* The reason phrase of the statuses App Check answers with. */
static inline const char *femu_appcheck_http_reason(uint16_t status)
  /* OK */
  _ensures(status == 200 ==> return == FEMU_APPCHECK_LITERAL(79y :: 75y :: 0y :: []))
  /* Bad Request */
  _ensures(status == 400 ==> return == FEMU_APPCHECK_LITERAL(66y :: 97y :: 100y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 0y :: []))
  /* Forbidden */
  _ensures(status == 403 ==> return == FEMU_APPCHECK_LITERAL(70y :: 111y :: 114y :: 98y :: 105y :: 100y :: 100y :: 101y :: 110y :: 0y :: []))
  /* Not Found */
  _ensures(status == 404 ==> return == FEMU_APPCHECK_LITERAL(78y :: 111y :: 116y :: 32y :: 70y :: 111y :: 117y :: 110y :: 100y :: 0y :: []))
  /* Method Not Allowed */
  _ensures(status == 405 ==> return == FEMU_APPCHECK_LITERAL(77y :: 101y :: 116y :: 104y :: 111y :: 100y :: 32y :: 78y :: 111y :: 116y :: 32y :: 65y :: 108y :: 108y :: 111y :: 119y :: 101y :: 100y :: 0y :: []))
  /* Too Many Requests */
  _ensures(status == 429 ==> return == FEMU_APPCHECK_LITERAL(84y :: 111y :: 111y :: 32y :: 77y :: 97y :: 110y :: 121y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 115y :: 0y :: []))
  /* Not Implemented */
  _ensures(status == 501 ==> return == FEMU_APPCHECK_LITERAL(78y :: 111y :: 116y :: 32y :: 73y :: 109y :: 112y :: 108y :: 101y :: 109y :: 101y :: 110y :: 116y :: 101y :: 100y :: 0y :: []))
  /* Internal Server Error */
  _ensures((status != 200 && status != 400 && status != 403 && status != 404 && status != 405 && status != 429 && status != 501) ==>
           return == FEMU_APPCHECK_LITERAL(73y :: 110y :: 116y :: 101y :: 114y :: 110y :: 97y :: 108y :: 32y :: 83y :: 101y :: 114y :: 118y :: 101y :: 114y :: 32y :: 69y :: 114y :: 114y :: 111y :: 114y :: 0y :: []))
{
  if (status == 200U) return "OK";
  if (status == 400U) return "Bad Request";
  if (status == 403U) return "Forbidden";
  if (status == 404U) return "Not Found";
  if (status == 405U) return "Method Not Allowed";
  if (status == 429U) return "Too Many Requests";
  if (status == 501U) return "Not Implemented";
  return "Internal Server Error";
}

#endif
