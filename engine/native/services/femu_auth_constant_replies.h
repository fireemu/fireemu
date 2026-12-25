#ifndef FEMU_AUTH_CONSTANT_REPLIES_H
#define FEMU_AUTH_CONSTANT_REPLIES_H

#include "femu_slice.h"

/* Included once by femu_auth.c. Each fixed reply borrows immutable literals and never allocates, even on an error path. */
#define AUTH_REPLY_NOT_FOUND_BODY "<!DOCTYPE html><html lang=en><title>Error 404 (Not Found)</title><p>Not Found</p></html>"
bool auth_reply_not_found(_out uint16_t *out_status, _out const char **out_reason, _out const char **out_content_type, _out femu_slice_t *out_body)
  _ensures(return && *out_status == 404 && *out_reason != NULL && *out_content_type != NULL)
  _ensures(out_body->ptr != NULL && out_body->len == 88)
{
  *out_status = 404U;
  *out_reason = "Not Found";
  *out_content_type = "text/html; charset=UTF-8";
  *out_body = (femu_slice_t){(const uint8_t *)AUTH_REPLY_NOT_FOUND_BODY, sizeof(AUTH_REPLY_NOT_FOUND_BODY) - 1U};
  return true;
}
#undef AUTH_REPLY_NOT_FOUND_BODY

#define AUTH_REPLY_BACKEND_ERROR_BODY "{\"error\":{\"code\":500,\"message\":\"Internal error encountered.\",\"errors\":[{\"message\":\"Internal error encountered.\",\"domain\":\"global\",\"reason\":\"backendError\"}],\"status\":\"INTERNAL\"}}"
bool auth_reply_backend_error(_out uint16_t *out_status, _out const char **out_reason, _out const char **out_content_type, _out femu_slice_t *out_body)
  _ensures(return && *out_status == 500 && *out_reason != NULL && *out_content_type != NULL)
  _ensures(out_body->ptr != NULL && out_body->len == 177)
{
  *out_status = 500U;
  *out_reason = "Internal Server Error";
  *out_content_type = "application/json";
  *out_body = (femu_slice_t){(const uint8_t *)AUTH_REPLY_BACKEND_ERROR_BODY, sizeof(AUTH_REPLY_BACKEND_ERROR_BODY) - 1U};
  return true;
}
#undef AUTH_REPLY_BACKEND_ERROR_BODY

#define AUTH_REPLY_QUOTA_UNAVAILABLE_BODY "{\"error\":{\"code\":500,\"message\":\"SIGNUP_QUOTA_UNAVAILABLE\",\"errors\":[{\"message\":\"SIGNUP_QUOTA_UNAVAILABLE\",\"domain\":\"global\",\"reason\":\"backendError\"}]}}"
static inline bool auth_reply_quota_unavailable(_out uint16_t *out_status, _out const char **out_reason, _out const char **out_content_type, _out femu_slice_t *out_body)
  _ensures(return && *out_status == 500 && *out_reason != NULL && *out_content_type != NULL)
  _ensures(out_body->ptr != NULL && out_body->len == 151)
{
  *out_status = 500U;
  *out_reason = "Internal Server Error";
  *out_content_type = "application/json";
  *out_body = (femu_slice_t){(const uint8_t *)AUTH_REPLY_QUOTA_UNAVAILABLE_BODY, sizeof(AUTH_REPLY_QUOTA_UNAVAILABLE_BODY) - 1U};
  return true;
}
#undef AUTH_REPLY_QUOTA_UNAVAILABLE_BODY

#endif
