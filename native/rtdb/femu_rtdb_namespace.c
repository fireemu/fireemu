/* Which database namespace a request addresses (fireemu-adapter-database/src/namespace.rs).
 *
 * The official emulator takes the `ns` query parameter, else the first label of a host name with dots
 * (`<ns>.firebaseio.com`, `<ns>.<region>.firebasedatabase.app`, `<ns>.localhost`), else its default namespace. Names
 * are lowercased; a name that does not start with a letter or digit, or holds anything but letters, digits and
 * hyphens, is refused. A namespace is a tenant boundary: the name alone selects the tree a request reads and writes,
 * so nothing but these bytes may reach it. */

#include "femu_rtdb_rest.h"

#include <string.h>

bool femu_rtdb_namespace_byte_ok(uint8_t b, bool first)
  _ensures(return == ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (!first && b == 45)))
{
  if (b >= 48U && b <= 57U) return true;
  if (b >= 65U && b <= 90U) return true;
  if (b >= 97U && b <= 122U) return true;
  return !first && b == 45U;
}

/* `validate`: the lowercased name, or false. */
static bool validate(femu_slice_t name, uint8_t *out, size_t cap, size_t *out_len) {
  if (name.len == 0U || name.len > cap) return false;
  for (size_t i = 0U; i < name.len; i++) {
    uint8_t b = name.ptr[i];
    if (!femu_rtdb_namespace_byte_ok(b, i == 0U)) return false;
    out[i] = (b >= (uint8_t)'A' && b <= (uint8_t)'Z') ? (uint8_t)(b + 32U) : b;
  }
  *out_len = name.len;
  return true;
}

/* `host_label`: the first label of a host name that has dots and is not an IP address literal. */
static bool host_label(femu_slice_t host, femu_slice_t *label) {
  if (host.len > 0U && host.ptr[0] == (uint8_t)'[') return false; /* an IPv6 literal names no namespace */
  size_t name_len = host.len;
  for (size_t i = host.len; i > 0U; i--) {
    if (host.ptr[i - 1U] == (uint8_t)':') { /* `rsplit_once(':')` */
      name_len = i - 1U;
      break;
    }
  }
  const uint8_t *dot = name_len > 0U ? (const uint8_t *)memchr(host.ptr, '.', name_len) : NULL;
  if (dot == NULL) return false;
  /* Every part non-empty and all digits: an IPv4 literal (or a number with dots). */
  bool numeric = true;
  size_t part = 0U;
  for (size_t i = 0U; i <= name_len && numeric; i++) {
    if (i == name_len || host.ptr[i] == (uint8_t)'.') {
      if (part == 0U) numeric = false;
      part = 0U;
    } else if (host.ptr[i] >= (uint8_t)'0' && host.ptr[i] <= (uint8_t)'9') {
      part++;
    } else {
      numeric = false;
    }
  }
  if (numeric) return false;
  *label = femu_slice_from_bytes(host.ptr, (size_t)(dot - host.ptr));
  return true;
}

bool femu_rtdb_namespace_route(bool has_ns, femu_slice_t ns, bool has_host, femu_slice_t host, femu_slice_t fallback,
                               uint8_t *out, size_t cap, size_t *out_len) {
  if (has_ns) return validate(ns, out, cap, out_len);
  femu_slice_t label;
  if (has_host && host_label(host, &label)) return validate(label, out, cap, out_len);
  if (fallback.len > cap) return false;
  if (fallback.len > 0U) memcpy(out, fallback.ptr, fallback.len);
  *out_len = fallback.len;
  return true;
}

femu_slice_t femu_rtdb_namespace_project(femu_slice_t ns) {
  static const char k_suffix[] = "-default-rtdb";
  size_t suffix_len = sizeof(k_suffix) - 1U;
  if (ns.len > suffix_len && memcmp(ns.ptr + ns.len - suffix_len, k_suffix, suffix_len) == 0) {
    return femu_slice_from_bytes(ns.ptr, ns.len - suffix_len);
  }
  return ns;
}
