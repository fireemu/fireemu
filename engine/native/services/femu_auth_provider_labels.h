#ifndef FEMU_AUTH_PROVIDER_LABELS_H
#define FEMU_AUTH_PROVIDER_LABELS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* V2 error fields, the collection path and redaction are part of the external response format. */
#define FEMU_IDP_LITERAL(...) ((const char *)_inline_pulse(Pulse.Lib.C.Palow.Ptr.literal_addr (__VA_ARGS__)))

static inline const char *femu_idp_status(uint16_t code)
  _ensures((code == 404) ==> return == FEMU_IDP_LITERAL(78y :: 79y :: 84y :: 95y :: 70y :: 79y :: 85y :: 78y :: 68y :: 0y :: []))
  _ensures((code == 409) ==> return == FEMU_IDP_LITERAL(65y :: 76y :: 82y :: 69y :: 65y :: 68y :: 89y :: 95y :: 69y :: 88y :: 73y :: 83y :: 84y :: 83y :: 0y :: []))
  _ensures((code != 404 && code != 409) ==> return == FEMU_IDP_LITERAL(73y :: 78y :: 86y :: 65y :: 76y :: 73y :: 68y :: 95y :: 65y :: 82y :: 71y :: 85y :: 77y :: 69y :: 78y :: 84y :: 0y :: []))
{
  if (code == 404) return "NOT_FOUND";
  if (code == 409) return "ALREADY_EXISTS";
  return "INVALID_ARGUMENT";
}

static inline const char *femu_idp_reason(uint16_t code)
  _ensures((code == 404) ==> return == FEMU_IDP_LITERAL(78y :: 111y :: 116y :: 32y :: 70y :: 111y :: 117y :: 110y :: 100y :: 0y :: []))
  _ensures((code == 409) ==> return == FEMU_IDP_LITERAL(67y :: 111y :: 110y :: 102y :: 108y :: 105y :: 99y :: 116y :: 0y :: []))
  _ensures((code != 404 && code != 409) ==> return == FEMU_IDP_LITERAL(66y :: 97y :: 100y :: 32y :: 82y :: 101y :: 113y :: 117y :: 101y :: 115y :: 116y :: 0y :: []))
{
  if (code == 404) return "Not Found";
  if (code == 409) return "Conflict";
  return "Bad Request";
}

static inline const char *femu_idp_collection_path(uint32_t kind)
  _ensures((kind == 0) ==> return == FEMU_IDP_LITERAL(47y :: 111y :: 97y :: 117y :: 116y :: 104y :: 73y :: 100y :: 112y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 115y :: 47y :: 0y :: []))
  _ensures((kind == 2) ==> return == FEMU_IDP_LITERAL(47y :: 105y :: 110y :: 98y :: 111y :: 117y :: 110y :: 100y :: 83y :: 97y :: 109y :: 108y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 115y :: 47y :: 0y :: []))
  _ensures((kind != 0 && kind != 2) ==> return == FEMU_IDP_LITERAL(47y :: 100y :: 101y :: 102y :: 97y :: 117y :: 108y :: 116y :: 83y :: 117y :: 112y :: 112y :: 111y :: 114y :: 116y :: 101y :: 100y :: 73y :: 100y :: 112y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 115y :: 47y :: 0y :: []))
{
  if (kind == 0) return "/oauthIdpConfigs/";
  if (kind == 2) return "/inboundSamlConfigs/";
  return "/defaultSupportedIdpConfigs/";
}

static inline const char *femu_idp_secret_display(bool given)
  _ensures((given) ==> return == FEMU_IDP_LITERAL(34y :: 91y :: 114y :: 101y :: 100y :: 97y :: 99y :: 116y :: 101y :: 100y :: 93y :: 34y :: 0y :: []))
  _ensures((!given) ==> return == FEMU_IDP_LITERAL(110y :: 117y :: 108y :: 108y :: 0y :: []))
{
  if (given) return "\"[redacted]\"";
  return "null";
}

static inline const char *femu_idp_seed_key(uint8_t kind)
  _ensures((kind == 0) ==> return == FEMU_IDP_LITERAL(111y :: 97y :: 117y :: 116y :: 104y :: 73y :: 100y :: 112y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 73y :: 100y :: 61y :: 0y :: []))
  _ensures((kind != 0) ==> return == FEMU_IDP_LITERAL(105y :: 110y :: 98y :: 111y :: 117y :: 110y :: 100y :: 83y :: 97y :: 109y :: 108y :: 67y :: 111y :: 110y :: 102y :: 105y :: 103y :: 73y :: 100y :: 61y :: 0y :: []))
{
  if (kind == 0) return "oauthIdpConfigId=";
  return "inboundSamlConfigId=";
}

#endif
