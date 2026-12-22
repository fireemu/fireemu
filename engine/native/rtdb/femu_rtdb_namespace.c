/* Which database namespace a request addresses (fireemu-adapter-database/src/namespace.rs).
 *
 * The official emulator takes the `ns` query parameter, else the first label of a host name with dots
 * (`<ns>.firebaseio.com`, `<ns>.<region>.firebasedatabase.app`, `<ns>.localhost`), else its default namespace. Names
 * are lowercased; a name that does not start with a letter or digit, or holds anything but letters, digits and
 * hyphens, is refused. A namespace is a tenant boundary: the name alone selects the tree a request reads and writes,
 * so nothing but these bytes may reach it. */

#include "femu_rtdb_rest.h"
#include "femu_rtdb_payload_plan.h"

bool femu_rtdb_namespace_byte_ok(uint8_t b, bool first)
  _ensures(return == ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (!first && b == 45)))
{
  if (b >= 48U && b <= 57U) return true;
  if (b >= 65U && b <= 90U) return true;
  if (b >= 97U && b <= 122U) return true;
  return !first && b == 45U;
}

#define FEMU_RTDB_NS_OK(b, first) \
  ((b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) || (!(first) && b == 45))

/* `validate`: whether `name` is a namespace name of at most `cap` bytes; its lowercase is then in `out`. Nothing is
 * written at or after `cap` or `len`. */
static bool name_lower(_array const uint8_t *name, size_t len, _array uint8_t *out, size_t cap)
  _requires(name._length >= len && out._length >= cap)
  _ensures(out._length == _old(out._length))
  _ensures(return == (len > 0 && len <= cap && _forall(size_t k, k < len ==> FEMU_RTDB_NS_OK(name[k], k == 0))))
  _ensures(return ==> _forall(size_t k, k < len ==> (_specint)out[k] == (_specint)name[k] + ((name[k] >= 65 && name[k] <= 90) ? 32 : 0)))
  _ensures(_forall(size_t k, (k < out._length && (k >= len || k >= cap)) ==> out[k] == _old(out[k])))
{
  if (len == 0U || len > cap) return false;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= cap && out._length == _old(out._length))
    _invariant(_forall(size_t k, k < i ==> FEMU_RTDB_NS_OK(name[k], k == 0)))
    _invariant(_forall(size_t k, k < i ==> (_specint)out[k] == (_specint)name[k] + ((name[k] >= 65 && name[k] <= 90) ? 32 : 0)))
    _invariant(_forall(size_t k, (k < out._length && k >= i) ==> out[k] == _old(out[k])))
    _decreases(len - i)
  {
    uint8_t b = name[i];
    if (!femu_rtdb_namespace_byte_ok(b, i == 0U)) return false;
    out[i] = (b >= 65U && b <= 90U) ? (uint8_t)(b + 32U) : b;
    i = i + 1U;
  }
  return true;
}

/* The length of a host without its port: up to the last colon (`rsplit_once(':')`). */
static size_t without_port(_array const uint8_t *host, size_t len)
  _requires(host._length >= len)
  _ensures(return <= len && (return < len ==> host[return] == 58))
  _ensures(_forall(size_t k, (k < len && (return == len || k > return)) ==> host[k] != 58))
{
  size_t i = len;
  while (i > 0U)
    _invariant(i <= len)
    _invariant(_forall(size_t k, (k >= i && k < len) ==> host[k] != 58))
    _decreases(i)
  {
    i = i - 1U;
    if (host[i] == 58U) return i;
  }
  return len;
}

/* The place of the first dot, `len` when there is none. */
static size_t first_dot(_array const uint8_t *host, size_t len)
  _requires(host._length >= len)
  _ensures(return <= len && (return < len ==> host[return] == 46))
  _ensures(_forall(size_t k, k < return ==> host[k] != 46))
{
  size_t i = 0U;
  while (i < len && host[i] != 46U)
    _invariant(i <= len)
    _invariant(_forall(size_t k, k < i ==> host[k] != 46))
    _decreases(len - i)
  {
    i = i + 1U;
  }
  return i;
}

/* Digits and dots with a digit on each side of every dot: an IPv4 literal, or a number with dots. */
#define FEMU_RTDB_NS_DIGIT(b) (b >= 48 && b <= 57)
#define FEMU_RTDB_NS_NUMERIC(host, len) \
  (len > 0 && FEMU_RTDB_NS_DIGIT(host[len - 1]) && \
   _forall(size_t k, k < len ==> (FEMU_RTDB_NS_DIGIT(host[k]) || (host[k] == 46 && k > 0))) && \
   _forall(size_t k, (k > 0 && k < len && host[k] == 46) ==> FEMU_RTDB_NS_DIGIT(host[k - 1])))
static bool is_numeric(_array const uint8_t *host, size_t len)
  _requires(host._length >= len)
  _ensures(return == FEMU_RTDB_NS_NUMERIC(host, len))
{
  bool digit = false; /* whether the byte before `i` is a digit */
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && digit == (i > 0 && FEMU_RTDB_NS_DIGIT(host[i - 1])))
    _invariant(_forall(size_t k, k < i ==> (FEMU_RTDB_NS_DIGIT(host[k]) || (host[k] == 46 && k > 0))))
    _invariant(_forall(size_t k, (k > 0 && k < i && host[k] == 46) ==> FEMU_RTDB_NS_DIGIT(host[k - 1])))
    _decreases(len - i)
  {
    uint8_t b = host[i];
    if (b >= 48U && b <= 57U) {
      digit = true;
    } else {
      if (b != 46U || !digit) return false;
      digit = false;
    }
    i = i + 1U;
  }
  return digit;
}

/* `host_label`: the length of the first label of `host`, a host name without its port, that has dots and is not an IP
 * address literal; `len` when the host names no namespace. */
static size_t host_label(_array const uint8_t *host, size_t len)
  _requires(host._length >= len)
  _ensures(return <= len && (return < len ==> (host[return] == 46 && _forall(size_t k, k < return ==> host[k] != 46))))
  _ensures((return < len) == (len > 0 && host[0] != 91 && _exists(size_t k, k < len && host[k] == 46) &&
                              !FEMU_RTDB_NS_NUMERIC(host, len)))
{
  if (len == 0U || host[0] == 91U) return len; /* an IPv6 literal names no namespace */
  size_t dot = first_dot(host, len);
  if (dot == len || is_numeric(host, len)) return len;
  return dot;
}

/* The length of `<project>` in `<project>-default-rtdb`, else `len`. */
#define FEMU_RTDB_NS_SUFFIX(ns, at) \
  (ns[at] == 45 && ns[at + 1] == 100 && ns[at + 2] == 101 && ns[at + 3] == 102 && ns[at + 4] == 97 && ns[at + 5] == 117 && \
   ns[at + 6] == 108 && ns[at + 7] == 116 && ns[at + 8] == 45 && ns[at + 9] == 114 && ns[at + 10] == 116 && \
   ns[at + 11] == 100 && ns[at + 12] == 98)
size_t femu_rtdb_namespace_project_len(_array const uint8_t *ns, size_t len)
{
  if (len <= 13U) return len;
  size_t at = len - 13U;
  return FEMU_RTDB_NS_SUFFIX(ns, at) ? at : len;
}

bool femu_rtdb_namespace_route(bool has_ns, femu_slice_t ns, bool has_host, femu_slice_t host, femu_slice_t fallback,
                               uint8_t *out, size_t cap, size_t *out_len) {
  size_t host_len = !has_ns && has_host ? without_port(host.ptr, host.len) : 0U;
  size_t label = host_label(host.ptr, host_len);
  int source = namespace_source(has_ns, label, host_len, fallback.len, cap);
  if (source < 0) return false;
  if (source == 0) {
    if (fallback.len > 0U) namespace_fallback(fallback.ptr, fallback.len, out, cap);
    *out_len = fallback.len;
    return true;
  }
  femu_slice_t name = source == 1 ? ns : femu_slice_from_bytes(host.ptr, label);
  if (!name_lower(name.ptr, name.len, out, cap)) return false;
  *out_len = name.len;
  return true;
}
