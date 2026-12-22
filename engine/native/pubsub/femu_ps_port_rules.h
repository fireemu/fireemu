#ifndef FEMU_PS_PORT_RULES_H
#define FEMU_PS_PORT_RULES_H
/* Pub/Sub port decisions (femu_ps_port.c): HTTP reasons, the strict REST negative cache, and the polling of held
 * Pulls, proved with C-with-PAL (scripts/verify-pal.sh). The port's own structs stay outside the proofs. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_ps_pb_delivery_rules.h"

_include_pulse(PsPort,
  module S = FStar.Seq
  let v1p (s: S.seq FStar.UInt8.t) = PsPbd.at s 0 = 47 && PsPbd.at s (0 + 1) = 118 && PsPbd.at s (0 + 2) = 49 && PsPbd.at s (0 + 3) = 47 && PsPbd.at s (0 + 4) = 112 && PsPbd.at s (0 + 5) = 114 && PsPbd.at s (0 + 6) = 111 && PsPbd.at s (0 + 7) = 106 && PsPbd.at s (0 + 8) = 101 && PsPbd.at s (0 + 9) = 99 && PsPbd.at s (0 + 10) = 116 && PsPbd.at s (0 + 11) = 115 && PsPbd.at s (0 + 12) = 47
  let subs (s: S.seq FStar.UInt8.t) (k: int) = PsPbd.at s k = 115 && PsPbd.at s (k + 1) = 117 && PsPbd.at s (k + 2) = 98 && PsPbd.at s (k + 3) = 115 && PsPbd.at s (k + 4) = 99 && PsPbd.at s (k + 5) = 114 && PsPbd.at s (k + 6) = 105 && PsPbd.at s (k + 7) = 112 && PsPbd.at s (k + 8) = 116 && PsPbd.at s (k + 9) = 105 && PsPbd.at s (k + 10) = 111 && PsPbd.at s (k + 11) = 110 && PsPbd.at s (k + 12) = 115 && PsPbd.at s (k + 13) = 47
  let neg_path (s: S.seq FStar.UInt8.t) (n qlen: nat) : nat =
    if qlen = 0 && n >= 27 && v1p s then
      (let sl = PsPbd.find s 13 n 47 in
       if sl < n && sl > 13 && n - (sl + 1) > 14 && subs s (sl + 1) && not (PsPbd.has s (sl + 15) n 47) &&
          not (PsPbd.has s (sl + 15) n 58) then sl else 0)
    else 0
)

#define FEMU_PS_PORT_V1(s) (s[0] == 47 && s[1] == 118 && s[2] == 49 && s[3] == 47 && s[4] == 112 && s[5] == 114 && s[6] == 111 && s[7] == 106 && s[8] == 101 && s[9] == 99 && s[10] == 116 && s[11] == 115 && s[12] == 47)
#define FEMU_PS_PORT_SUBS(s, k) (s[k] == 115 && s[k + 1] == 117 && s[k + 2] == 98 && s[k + 3] == 115 && s[k + 4] == 99 && s[k + 5] == 114 && s[k + 6] == 105 && s[k + 7] == 112 && s[k + 8] == 116 && s[k + 9] == 105 && s[k + 10] == 111 && s[k + 11] == 110 && s[k + 12] == 115 && s[k + 13] == 47)

/* The reason phrase of an HTTP status, as an index: 0 OK, 1 Bad Request, 2 Unauthorized, 3 Forbidden, 4 Not Found,
 * 5 Method Not Allowed, 6 Conflict, 7 Too Many Requests, 8 Not Implemented, 9 Internal Server Error (any other). */
static inline uint32_t femu_ps_port_reason(uint32_t status)
  _ensures(return == (status == 200 ? 0 : status == 400 ? 1 : status == 401 ? 2 : status == 403 ? 3 : status == 404 ? 4 :
                      status == 405 ? 5 : status == 409 ? 6 : status == 429 ? 7 : status == 501 ? 8 : 9))
{
  switch (status) {
    case 200U: return 0U;
    case 400U: return 1U;
    case 401U: return 2U;
    case 403U: return 3U;
    case 404U: return 4U;
    case 405U: return 5U;
    case 409U: return 6U;
    case 429U: return 7U;
    case 501U: return 8U;
    default: return 9U;
  }
}

/* A negative-cache entry armed at `armed` is alive at `now` for 10,350 ms (Rust RECORDED_TTL), and not before it. */
static inline bool femu_ps_neg_alive(int64_t armed, int64_t now)
  _ensures(return == (now >= armed && (_specint)now - (_specint)armed < 10350000000))
{
  if (now < armed) return false;
  return (uint64_t)now - (uint64_t)armed < 10350000000ULL;
}

/* Whether `s[k..k + 14)` is `subscriptions/`. */
static inline bool femu_ps_subscriptions_at(_array const uint8_t *s, size_t n, size_t k)
  _requires(n <= s._length && k <= n && n - k >= 14)
  _ensures((_Bool)_inline_pulse($(return) == PsPort.subs (reveal val_s) (SizeT.v $(k))))
{
  (void)n;
  return FEMU_PS_PORT_SUBS(s, k);
}

/* A subscription resource path `/v1/projects/{project}/subscriptions/{id}` without a query, a non-empty project and
 * an id with no `/` or `:`: the index of the `/` that ends the project (the project is `s[13..return)` and the id
 * `s[return + 15..n)`), or 0 when the path is not one. */
static inline size_t femu_ps_neg_sub_path(_array const uint8_t *s, size_t n, size_t query_len)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == PsPort.neg_path (reveal val_s) (SizeT.v $(n)) (SizeT.v $(query_len))))
  _ensures(return == 0 || (13 < return && return + 15 < n))
{
  if (query_len > 0U || n < 27U || !FEMU_PS_PORT_V1(s)) return 0U;
  size_t sl = femu_ps_find_byte(s, 13U, n, 47U);
  if (sl >= n || sl == 13U) return 0U;
  size_t p = sl + 1U;
  if (n - p <= 14U || !femu_ps_subscriptions_at(s, n, p)) return 0U;
  if (femu_ps_has_byte(s, sl + 15U, n, 47U) || femu_ps_has_byte(s, sl + 15U, n, 58U)) return 0U;
  return sl;
}

/* The negative-cache key `project NUL id` fits the 512-byte buffer. */
static inline bool femu_ps_neg_key_fits(size_t project_len, size_t id_len)
  _requires(project_len <= 65536 && id_len <= 65536)
  _ensures(return == ((_specint)project_len + 1 + (_specint)id_len <= 512))
{
  return project_len + 1U + id_len <= 512U;
}

/* The request method the negative cache looks at: 1 GET, 2 PATCH, 3 DELETE, 0 another. */
static inline uint32_t femu_ps_neg_method(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == ((n == 3 && s[0] == 71 && s[1] == 69 && s[2] == 84) ? 1 :
                      ((n == 5 && s[0] == 80 && s[1] == 65 && s[2] == 84 && s[3] == 67 && s[4] == 72) ? 2 :
                       ((n == 6 && s[0] == 68 && s[1] == 69 && s[2] == 76 && s[3] == 69 && s[4] == 84 && s[5] == 69) ? 3 : 0))))
{
  if (n == 3U && s[0] == 71U && s[1] == 69U && s[2] == 84U) return 1U;
  if (n == 5U && s[0] == 80U && s[1] == 65U && s[2] == 84U && s[3] == 67U && s[4] == 72U) return 2U;
  if (n == 6U && s[0] == 68U && s[1] == 69U && s[2] == 76U && s[3] == 69U && s[4] == 84U && s[5] == 69U) return 3U;
  return 0U;
}

/* Whether a request looks up an armed 404: a cached path read by GET, PATCH or DELETE. */
static inline bool femu_ps_neg_looks_up(bool cached_path, uint32_t method)
  _ensures(return == (cached_path && method >= 1 && method <= 3))
{
  return cached_path && method >= 1U && method <= 3U;
}

/* What the negative cache records after a request on a cached path that missed it: 0 nothing, 1 a GET 200
 * exemption, 2 an armed 404 (GET or PATCH, unless an exemption is alive). */
static inline uint32_t femu_ps_neg_record(bool cached_path, bool hit, uint32_t method, uint32_t status, bool exempt)
  _ensures(return == ((!cached_path || hit) ? 0 :
                      ((method == 1 && status == 200) ? 1 :
                       (((method == 1 || method == 2) && status == 404 && !exempt) ? 2 : 0))))
{
  if (!cached_path || hit) return 0U;
  if (method == 1U && status == 200U) return 1U;
  if ((method == 1U || method == 2U) && status == 404U && !exempt) return 2U;
  return 0U;
}

/* A full negative cache (4096 entries) drops its oldest entry before it takes another. */
static inline bool femu_ps_neg_evicts(size_t count)
  _ensures(return == (count >= 4096))
{
  return count >= 4096U;
}

/* A waiting gRPC Pull at `now`: 0 not yet due, 1 polled again, 2 its 20 s are over (the last answer goes out). */
static inline uint32_t femu_ps_pull_tick(uint64_t now, uint64_t deadline, uint64_t next_poll)
  _ensures(return == (now >= deadline ? 2 : (now < next_poll ? 0 : 1)))
{
  if (now >= deadline) return 2U;
  return now < next_poll ? 0U : 1U;
}

/* A held REST Pull is polled once `now` reaches its next poll. */
static inline bool femu_ps_hold_due(uint64_t now, uint64_t next_poll)
  _ensures(return == (now >= next_poll))
{
  return now >= next_poll;
}

/* A gRPC Pull stays listed when it may wait and its time is not over. */
static inline bool femu_ps_pull_keeps_waiting(bool may_wait, bool final)
  _ensures(return == (may_wait && !final))
{
  return may_wait && !final;
}

/* A StreamingPull delivery round sends when it succeeded with something to send. */
static inline bool femu_ps_stream_sends(bool ok, size_t len)
  _ensures(return == (ok && len > 0))
{
  return ok && len > 0U;
}

/* An allocation of `n` bytes takes at least one, so the pointer of an empty copy is real. */
static inline size_t femu_ps_copy_size(size_t n)
  _ensures(return == (n == 0 ? 1 : n))
{
  return n == 0U ? 1U : n;
}

/* A held Pull keeps at most eight headers (more can never be admitted). */
static inline bool femu_ps_hold_keeps_header(size_t index, size_t count, size_t kept)
  _ensures(return == (index < count && kept < 8))
{
  return index < count && kept < 8U;
}

/* A gRPC Pull stream opens once its state and its copy of the credentials are allocated. */
static inline bool femu_ps_pull_open_allocated(bool have_state, bool have_credentials)
  _ensures(return == (have_state && have_credentials))
{
  return have_state && have_credentials;
}

/* The port runs strict when the profile kind is FEMU_PROFILE_STRICT (1). */
static inline bool femu_ps_port_strict(uint32_t kind)
  _ensures(return == (kind == 1))
{
  return kind == 1U;
}

#endif
