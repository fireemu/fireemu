#ifndef FEMU_AUTH_KEY_REPLIES_H
#define FEMU_AUTH_KEY_REPLIES_H

#include "femu_slice.h"

/* The two upstream services differ in their errors array. The selected JSON must fit the existing response builder without growing it. */
#define AUTH_REPLY_UNREGISTERED_IT "{\"error\":{\"code\":403,\"message\":\"Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other form of API consumer identity to call this API.\",\"errors\":[{\"message\":\"Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other form of API consumer identity to call this API.\",\"domain\":\"global\",\"reason\":\"forbidden\"}],\"status\":\"PERMISSION_DENIED\"}}"
#define AUTH_REPLY_UNREGISTERED_ST "{\"error\":{\"code\":403,\"message\":\"Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other form of API consumer identity to call this API.\",\"status\":\"PERMISSION_DENIED\"}}"
static inline femu_slice_t auth_reply_unregistered(bool identity_toolkit)
  _ensures(return.ptr != NULL && return.len == (identity_toolkit ? 443 : 221))
  _ensures(return.len <= 512)
{
  if (identity_toolkit) return (femu_slice_t){(const uint8_t *)AUTH_REPLY_UNREGISTERED_IT, sizeof(AUTH_REPLY_UNREGISTERED_IT) - 1U};
  return (femu_slice_t){(const uint8_t *)AUTH_REPLY_UNREGISTERED_ST, sizeof(AUTH_REPLY_UNREGISTERED_ST) - 1U};
}
#undef AUTH_REPLY_UNREGISTERED_IT
#undef AUTH_REPLY_UNREGISTERED_ST

#define AUTH_REPLY_INVALID_API_KEY_IT "{\"error\":{\"code\":400,\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":\"googleapis.com\",\"metadata\":{\"service\":\"identitytoolkit.googleapis.com\"},\"reason\":\"API_KEY_INVALID\"},{\"@type\":\"type.googleapis.com/google.rpc.LocalizedMessage\",\"locale\":\"en-US\",\"message\":\"API key not valid. Please pass a valid API key.\"}],\"errors\":[{\"domain\":\"global\",\"message\":\"API key not valid. Please pass a valid API key.\",\"reason\":\"badRequest\"}],\"message\":\"API key not valid. Please pass a valid API key.\",\"status\":\"INVALID_ARGUMENT\"}}"
#define AUTH_REPLY_INVALID_API_KEY_ST "{\"error\":{\"code\":400,\"details\":[{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"domain\":\"googleapis.com\",\"metadata\":{\"service\":\"securetoken.googleapis.com\"},\"reason\":\"API_KEY_INVALID\"},{\"@type\":\"type.googleapis.com/google.rpc.LocalizedMessage\",\"locale\":\"en-US\",\"message\":\"API key not valid. Please pass a valid API key.\"}],\"message\":\"API key not valid. Please pass a valid API key.\",\"status\":\"INVALID_ARGUMENT\"}}"
static inline femu_slice_t auth_reply_invalid_api_key(bool identity_toolkit)
  _ensures(return.ptr != NULL && return.len == (identity_toolkit ? 534 : 417))
  _ensures(return.len <= 640)
{
  if (identity_toolkit) return (femu_slice_t){(const uint8_t *)AUTH_REPLY_INVALID_API_KEY_IT, sizeof(AUTH_REPLY_INVALID_API_KEY_IT) - 1U};
  return (femu_slice_t){(const uint8_t *)AUTH_REPLY_INVALID_API_KEY_ST, sizeof(AUTH_REPLY_INVALID_API_KEY_ST) - 1U};
}
#undef AUTH_REPLY_INVALID_API_KEY_IT
#undef AUTH_REPLY_INVALID_API_KEY_ST

/* The emulator always includes the errors array, even for Secure Token. */
#define FEMU_AUTH_MISSING_KEY "{\"error\":{\"code\":403,\"message\":\"The request is missing a valid API key.\",\"errors\":[{\"message\":\"The request is missing a valid API key.\",\"reason\":\"forbidden\",\"domain\":\"global\"}],\"status\":\"PERMISSION_DENIED\"}}"
static inline bool auth_reply_emulator_missing_api_key(_out uint16_t *out_status, _out const char **out_reason,
                                                        _out const char **out_content_type, _out femu_slice_t *out_body)
  _ensures(return && *out_status == 403 && *out_reason != NULL && *out_content_type != NULL)
  _ensures(out_body->ptr != NULL && out_body->len == 207)
{
  *out_status = 403U;
  *out_reason = "Forbidden";
  *out_content_type = "application/json";
  *out_body = (femu_slice_t){(const uint8_t *)FEMU_AUTH_MISSING_KEY, sizeof(FEMU_AUTH_MISSING_KEY) - 1U};
  return true;
}
#undef FEMU_AUTH_MISSING_KEY

#endif
