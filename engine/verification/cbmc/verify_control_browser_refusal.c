#include <assert.h>
#include <string.h>

/* Model the C library search, which CBMC does not provide on macOS. */
void *memchr(const void *bytes, int value, size_t count) {
  const unsigned char *start = bytes;
  for (size_t i = 0U; i < count; i++) {
    if (start[i] == (unsigned char)value) return (void *)(start + i);
  }
  return NULL;
}

#include "../../native/io/femu_server_routes.c"

uint8_t nondet_uint8_t(void);
size_t nondet_size_t(void);

static bool literal_at(const uint8_t *bytes, size_t length, size_t at, const char *literal) {
  const size_t n = strlen(literal);
  if (at > length || n > length - at) return false;
  for (size_t i = 0U; i < n; i++) {
    if (bytes[at + i] != (uint8_t)literal[i]) return false;
  }
  return true;
}

static control_post_error_t expected_format(const uint8_t *method, size_t method_len,
                                             const uint8_t *path, size_t path_len) {
  const size_t prefix_len = sizeof("/v1/sessions/") - 1U;
  const size_t observation_len = sizeof("/appCheck/observations") - 1U;
  if (method_len != 4U || !literal_at(method, method_len, 0U, "POST") ||
      !literal_at(path, path_len, 0U, "/v1/sessions/")) {
    return CONTROL_POST_ERROR_DEFAULT;
  }
  if (path_len >= prefix_len + observation_len &&
      literal_at(path, path_len, path_len - observation_len, "/appCheck/observations")) {
    return CONTROL_POST_ERROR_OBSERVATIONS;
  }
  size_t slash = prefix_len;
  while (slash < path_len && path[slash] != '/') slash++;
  if (slash == prefix_len || !literal_at(path, path_len, slash, "/snapshots")) {
    return CONTROL_POST_ERROR_DEFAULT;
  }
  const size_t item = slash + sizeof("/snapshots") - 1U;
  if (item == path_len) return CONTROL_POST_ERROR_SNAPSHOTS;
  const size_t restore_len = sizeof(":restore") - 1U;
  if (path[item] != '/' || path_len - item <= restore_len + 1U) return CONTROL_POST_ERROR_DEFAULT;
  const size_t suffix = path_len - restore_len;
  for (size_t i = item + 1U; i < suffix; i++) {
    if (path[i] == '/') return CONTROL_POST_ERROR_DEFAULT;
  }
  return literal_at(path, path_len, suffix, ":restore") ? CONTROL_POST_ERROR_SNAPSHOTS : CONTROL_POST_ERROR_DEFAULT;
}

void proof_control_browser_refusal(void) {
  uint8_t method[5], path[48];
  for (size_t i = 0U; i < sizeof(method); i++) method[i] = nondet_uint8_t();
  for (size_t i = 0U; i < sizeof(path); i++) path[i] = nondet_uint8_t();
  const size_t method_len = nondet_size_t(), path_len = nondet_size_t();
  __CPROVER_assume(method_len <= sizeof(method));
  __CPROVER_assume(path_len <= sizeof(path));

  const control_post_error_t actual = control_post_error(femu_slice_from_bytes(method, method_len),
                                                         femu_slice_from_bytes(path, path_len));
  assert(actual == expected_format(method, method_len, path, path_len));
}
