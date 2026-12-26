#ifndef FEMU_APPCHECK_LABELS_H
#define FEMU_APPCHECK_LABELS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* App Check's tables from a number to a fixed text, proved with PAL: each contract names the bytes of the text returned
 * for each input. femu_appcheck.c checks the numbers against the enums. */

/* The string literal with these bytes (its closing 0 included). */
#define FEMU_APPCHECK_LITERAL(...) /* written with ::, since a `;` ends a declaration for the lint */ \
  ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))

/* Byte order of the service labels: app-check, auth, database, firestore, functions, storage, unknown. */
static inline uint8_t femu_authcfg_ac_service_rank(uint8_t service)
  _ensures(return == (service == 4 ? 0 : (service == 0 ? 1 : (service == 5 ? 2 : (service == 1 ? 3 : (service == 3 ? 4 : (service == 2 ? 5 : 6)))))))
{
  if (service == 4U) return 0U;
  if (service == 0U) return 1U;
  if (service == 5U) return 2U;
  if (service == 1U) return 3U;
  if (service == 3U) return 4U;
  if (service == 2U) return 5U;
  return 6U;
}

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
  _ensures(service == 5 ==> return == FEMU_APPCHECK_LITERAL(100y :: 97y :: 116y :: 97y :: 98y :: 97y :: 115y :: 101y :: 0y :: []))
  /* unknown */
  _ensures((service != 0 && service != 1 && service != 2 && service != 3 && service != 4 && service != 5) ==>
           return == FEMU_APPCHECK_LITERAL(117y :: 110y :: 107y :: 110y :: 111y :: 119y :: 110y :: 0y :: []))
{
  if (service == 0U) return "auth";
  if (service == 1U) return "firestore";
  if (service == 2U) return "storage";
  if (service == 3U) return "functions";
  if (service == 4U) return "app-check";
  if (service == 5U) return "database";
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

/* The public code of a refused credential (`femu_appcheck_failure_t`); the empty text for none. */
static inline const char *femu_appcheck_failure_code(uint8_t failure)
  /* (empty) */
  _ensures(failure == 0 ==> return == FEMU_APPCHECK_LITERAL(0y :: []))
  /* APP_CHECK_BAD_SIGNATURE */
  _ensures(failure == 4 ==> return == FEMU_APPCHECK_LITERAL(65y :: 80y :: 80y :: 95y :: 67y :: 72y :: 69y :: 67y :: 75y :: 95y :: 66y :: 65y :: 68y :: 95y :: 83y :: 73y :: 71y :: 78y :: 65y :: 84y :: 85y :: 82y :: 69y :: 0y :: []))
  /* APP_CHECK_EXPIRED */
  _ensures((failure == 5 || failure == 6) ==> return == FEMU_APPCHECK_LITERAL(65y :: 80y :: 80y :: 95y :: 67y :: 72y :: 69y :: 67y :: 75y :: 95y :: 69y :: 88y :: 80y :: 73y :: 82y :: 69y :: 68y :: 0y :: []))
  /* APP_CHECK_WRONG_PROJECT */
  _ensures((failure == 7 || failure == 8 || failure == 11) ==> return == FEMU_APPCHECK_LITERAL(65y :: 80y :: 80y :: 95y :: 67y :: 72y :: 69y :: 67y :: 75y :: 95y :: 87y :: 82y :: 79y :: 78y :: 71y :: 95y :: 80y :: 82y :: 79y :: 74y :: 69y :: 67y :: 84y :: 0y :: []))
  /* APP_CHECK_UNKNOWN_APP */
  _ensures((failure == 9 || failure == 10) ==> return == FEMU_APPCHECK_LITERAL(65y :: 80y :: 80y :: 95y :: 67y :: 72y :: 69y :: 67y :: 75y :: 95y :: 85y :: 78y :: 75y :: 78y :: 79y :: 87y :: 78y :: 95y :: 65y :: 80y :: 80y :: 0y :: []))
  /* APP_CHECK_WRONG_EPOCH */
  _ensures(failure == 12 ==> return == FEMU_APPCHECK_LITERAL(65y :: 80y :: 80y :: 95y :: 67y :: 72y :: 69y :: 67y :: 75y :: 95y :: 87y :: 82y :: 79y :: 78y :: 71y :: 95y :: 69y :: 80y :: 79y :: 67y :: 72y :: 0y :: []))
  /* APP_CHECK_MALFORMED */
  _ensures((failure != 0 && failure != 4 && failure != 5 && failure != 6 && failure != 7 && failure != 8 && failure != 11 && failure != 9 && failure != 10 && failure != 12) ==>
           return == FEMU_APPCHECK_LITERAL(65y :: 80y :: 80y :: 95y :: 67y :: 72y :: 69y :: 67y :: 75y :: 95y :: 77y :: 65y :: 76y :: 70y :: 79y :: 82y :: 77y :: 69y :: 68y :: 0y :: []))
{
  if (failure == 0U) return "";
  if (failure == 4U) return "APP_CHECK_BAD_SIGNATURE";
  if (failure == 5U || failure == 6U) return "APP_CHECK_EXPIRED";
  if (failure == 7U || failure == 8U || failure == 11U) return "APP_CHECK_WRONG_PROJECT";
  if (failure == 9U || failure == 10U) return "APP_CHECK_UNKNOWN_APP";
  if (failure == 12U) return "APP_CHECK_WRONG_EPOCH";
  return "APP_CHECK_MALFORMED";
}


/* The reason the Admin SDK's own verification gives for a refused credential; `NULL` for none. */
static inline const char *femu_appcheck_admin_rejection(uint8_t failure)
  _ensures(failure == 0 ==> return == NULL)
  /* no-matching-kid */
  _ensures((failure == 3 || failure == 12) ==> return == FEMU_APPCHECK_LITERAL(110y :: 111y :: 45y :: 109y :: 97y :: 116y :: 99y :: 104y :: 105y :: 110y :: 103y :: 45y :: 107y :: 105y :: 100y :: 0y :: []))
  /* invalid-signature */
  _ensures(failure == 4 ==> return == FEMU_APPCHECK_LITERAL(105y :: 110y :: 118y :: 97y :: 108y :: 105y :: 100y :: 45y :: 115y :: 105y :: 103y :: 110y :: 97y :: 116y :: 117y :: 114y :: 101y :: 0y :: []))
  /* token-expired */
  _ensures(failure == 6 ==> return == FEMU_APPCHECK_LITERAL(116y :: 111y :: 107y :: 101y :: 110y :: 45y :: 101y :: 120y :: 112y :: 105y :: 114y :: 101y :: 100y :: 0y :: []))
  /* not-yet-valid */
  _ensures(failure == 5 ==> return == FEMU_APPCHECK_LITERAL(110y :: 111y :: 116y :: 45y :: 121y :: 101y :: 116y :: 45y :: 118y :: 97y :: 108y :: 105y :: 100y :: 0y :: []))
  /* claims */
  _ensures((failure == 7 || failure == 8 || failure == 11) ==> return == FEMU_APPCHECK_LITERAL(99y :: 108y :: 97y :: 105y :: 109y :: 115y :: 0y :: []))
  /* unknown-app */
  _ensures((failure == 9 || failure == 10) ==> return == FEMU_APPCHECK_LITERAL(117y :: 110y :: 107y :: 110y :: 111y :: 119y :: 110y :: 45y :: 97y :: 112y :: 112y :: 0y :: []))
  /* malformed */
  _ensures((failure != 0 && failure != 3 && failure != 12 && failure != 4 && failure != 6 && failure != 5 && failure != 7 && failure != 8 && failure != 11 && failure != 9 && failure != 10) ==>
           return == FEMU_APPCHECK_LITERAL(109y :: 97y :: 108y :: 102y :: 111y :: 114y :: 109y :: 101y :: 100y :: 0y :: []))
{
  if (failure == 0U) return NULL;
  if (failure == 3U || failure == 12U) return "no-matching-kid";
  if (failure == 4U) return "invalid-signature";
  if (failure == 6U) return "token-expired";
  if (failure == 5U) return "not-yet-valid";
  if (failure == 7U || failure == 8U || failure == 11U) return "claims";
  if (failure == 9U || failure == 10U) return "unknown-app";
  return "malformed";
}


/* The mode a product is served under (`femu_appcheck_mode_t`): Auth, Firestore and Storage as configured once App
 * Check is on, callable Functions always classified and never refused here, anything else off. */
static inline uint8_t femu_appcheck_effective_mode(uint8_t service, bool enabled, uint8_t configured)
  _ensures(return == ((service <= 2 || service == 5) ? (enabled ? configured : 0) : (service == 3 ? 1 : 0)))
{
  if (service <= 2U || service == 5U) return enabled ? configured : 0U;
  return service == 3U ? 1U : 0U;
}

#endif
