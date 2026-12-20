/* Layered conformance driver for URL, Host, Push endpoint, and Origin predicates/extractors.
 *
 * Reads one command per line on stdin:
 *   T          prints `<signed_tag_len> <fixture_tag_len>`
 *   U <hex|->  evaluates all URL/Host/Origin layers on the decoded bytes and prints one JSON line
 *              separating extraction (`extract`) and fireemu admission policies (`policy`).
 *
 * Calls production functions unchanged without modifying native/. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "femu_auth_internal.h"
#include "femu_host_guard.h"
#include "femu_ps_pb_delivery.h"
#include "femu_ps_push.h"
#include "femu_storage_xml.h"
#include "femu_wire.h"

static size_t unhex(const char *s, uint8_t *out, size_t cap) {
  size_t n = 0;
  if (s[0] == '-' || s[0] == '\0') return 0;
  for (; s[0] != '\0' && s[1] != '\0' && s[0] != ' ' && n < cap; s += 2) {
    unsigned v = 0;
    if (sscanf(s, "%2x", &v) != 1) break;
    out[n++] = (uint8_t)v;
  }
  return n;
}

static void put_hex_field(const uint8_t *p, size_t n) {
  putchar('"');
  for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
  putchar('"');
}

int main(void) {
  /* Allow hex input on both sides of the http crate's 65534-byte URI limit. */
  static char line[1U << 18];
  static uint8_t buf[1U << 17];
  while (fgets(line, sizeof(line), stdin) != NULL) {
    line[strcspn(line, "\r\n")] = '\0';
    if (line[0] == '\0') continue;
    if (line[0] == 'T') {
      printf("%zu %zu\n", oidc_authority_len(FEMU_OIDC_AUTHORITY_SIGNED),
             oidc_authority_len(FEMU_OIDC_AUTHORITY_FIXTURE));
      continue;
    }
    if (line[0] != 'U' || line[1] != ' ') {
      fprintf(stderr, "urls_driver: bad command\n");
      return 2;
    }
    size_t n = unhex(line + 2, buf, sizeof(buf));
    femu_slice_t input = femu_slice_from_bytes(buf, n);

    bool uri_abs = femu_auth_uri_absolute(input.ptr, input.len);
    bool push_emu = femu_ps_pb_push_endpoint_is_http_uri(input);
    bool push_https = push_emu && femu_ps_pb_push_endpoint_is_https(input);
    bool push_local = femu_ps_pb_push_endpoint_is_local(input);
    bool push_strict = push_emu && (push_https || push_local);
    bool origin_local = femu_origin_is_loopback(input);

    femu_slice_t stripped = femu_storage_host_without_port(input);
    char norm[FEMU_HOST_MAX_NAME_BYTES + 1U];
    size_t norm_len = 0U;
    bool has_norm = femu_host_normalize_name(buf, n, norm, sizeof(norm), &norm_len);

    femu_ps_push_endpoint_t ep;
    memset(&ep, 0, sizeof(ep));
    const char *why = NULL;
    bool ep_ok = femu_ps_push_endpoint_parse(input, &ep, &why);

    fputs("{\"extract\":{\"uri_is_absolute\":", stdout);
    fputs(uri_abs ? "true" : "false", stdout);
    fputs(",\"host_without_port_hex\":", stdout);
    put_hex_field(stripped.ptr, stripped.len);
    fputs(",\"normalize_name_hex\":", stdout);
    if (has_norm) put_hex_field((const uint8_t *)norm, norm_len);
    else fputs("null", stdout);
    fputs(",\"push_endpoint\":{\"ok\":", stdout);
    fputs(ep_ok ? "true" : "false", stdout);
    if (ep_ok) {
      fputs(",\"host_hex\":", stdout);
      put_hex_field(ep.host.ptr, ep.host.len);
      printf(",\"port\":%u,\"authority_hex\":", (unsigned)ep.port);
      put_hex_field(ep.authority.ptr, ep.authority.len);
      fputs(",\"path_hex\":", stdout);
      if (ep.path.len == 0U) put_hex_field((const uint8_t *)"/", 1U);
      else put_hex_field(ep.path.ptr, ep.path.len);
    } else {
      fputs(",\"error_hex\":", stdout);
      const char *msg = why != NULL ? why : "";
      put_hex_field((const uint8_t *)msg, strlen(msg));
    }
    fputs("}},\"policy\":{\"push_emulator\":", stdout);
    fputs(push_emu ? "true" : "false", stdout);
    fputs(",\"push_https\":", stdout);
    fputs(push_https ? "true" : "false", stdout);
    fputs(",\"push_local\":", stdout);
    fputs(push_local ? "true" : "false", stdout);
    fputs(",\"push_strict\":", stdout);
    fputs(push_strict ? "true" : "false", stdout);
    fputs(",\"origin_local\":", stdout);
    fputs(origin_local ? "true" : "false", stdout);
    fputs("}}\n", stdout);
  }
  return 0;
}
