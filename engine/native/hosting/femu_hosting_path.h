#ifndef FEMU_HOSTING_PATH_H
#define FEMU_HOSTING_PATH_H
/* Request paths of Hosting: dot segments, repeated slashes and the `cleanUrls` and `trailingSlash` answers, proved with
 * C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_hosting_policy.h"
#include "femu_hosting_request_scan.h"

_include_pulse(FemuHostingPath,
  module S = FStar.Seq
  let slash (s: S.seq FStar.UInt8.t) (i: nat) = FemuHostingDots.byte s i = 47 || FemuHostingDots.byte s i = 92
  (* The end of the segment at `i` of the first n bytes of a path: the next slash of either kind, or `n`. *)
  let rec seg_end (s: S.seq FStar.UInt8.t) (n: nat) (i: nat{i <= n}) : Tot (e: nat{i <= e /\ e <= n}) (decreases n - i) =
    if i = n then n else if slash s i then i else seg_end s n (i + 1)
  (* 1 when some segment from `i` on decodes to `.` or `..`, else 0. *)
  let rec dotted (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot (d: nat{d <= 1}) (decreases (if i <= n then n - i + 1 else 0)) =
    if i > n then 0 else
    let e = seg_end s n i in
    if FemuHostingDots.dots s e i 0 0 0 <> 0 then 1 else if e < n then dotted s n (e + 1) else 0

  (* Repeated slashes: where the first byte at `i` or after it stands that is not a '/' behind another '/'. *)
  let rec next_kept (s: S.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if i <= n then n - i else 0)) =
    if i >= n then n
    else if i > 0 && FemuHostingDots.byte s i = 47 && FemuHostingDots.byte s (i - 1) = 47 then next_kept s n (i + 1) else i
  (* Where the k-th byte that is left stands in `s`. *)
  let rec kept_at (s: S.seq FStar.UInt8.t) (n: nat) (k: nat) : Tot nat (decreases k) =
    if k = 0 then next_kept s n 0 else next_kept s n (kept_at s n (k - 1) + 1)
  let kept_byte (s: S.seq FStar.UInt8.t) (n: nat) (k: nat) : nat = FemuHostingDots.byte s (kept_at s n k)

  let hex (c: nat) = (c >= 48 && c <= 57) || (c >= 65 && c <= 70) || (c >= 97 && c <= 102)
  (* The byte at `k` of the segment from lo to hi, where a digit of a whole `%XX` escape is in upper case. *)
  let seg_byte (s: S.seq FStar.UInt8.t) (lo hi: nat) (k: int) : nat =
    if k < 0 then 0 else
    let c = FemuHostingDots.byte s k in
    if k > lo && k < hi && c >= 97 && c <= 102 &&
       (if FemuHostingDots.byte s (k - 1) = 37 then hi - k > 1 && hex (FemuHostingDots.byte s (k + 1))
        else k - lo >= 2 && FemuHostingDots.byte s (k - 2) = 37 && hex (FemuHostingDots.byte s (k - 1)))
    then c - 32 else c

  (* Dot segments (RFC 3986 section 5.2.4): the path that is written (`acc`) after some segments, where the next one starts
     (`at`), and whether there is one (`more`). *)
  noeq type dot_state = { at: nat; acc: S.seq nat; more: nat }
  (* The length that is left when the last segment is dropped. *)
  let rec popped (a: S.seq nat) (n: nat{n <= S.length a}) : Tot (r: nat{r <= n}) (decreases n) =
    if n <= 1 then 0 else if S.index a (n - 1) = 47 then n - 1 else popped a (n - 1)
  let dot_step (s: S.seq FStar.UInt8.t) (n: nat) (x: dot_state) : dot_state =
    if x.more = 0 || x.at > n then x else
    let e = seg_end s n x.at in
    let d = FemuHostingDots.dots s e x.at 0 0 0 in
    let acc =
      if d = 0 then S.append x.acc (S.append (S.create 1 47) (S.init (e - x.at) (fun k -> seg_byte s x.at e (x.at + k))))
      else
        let a = if d = 2 then S.slice x.acc 0 (popped x.acc (S.length x.acc)) else x.acc in
        if e = n then S.append a (S.create 1 47) else a in
    { at = (if e < n then e + 1 else x.at); acc = acc; more = (if e < n then 1 else 0) }
  let rec dot_run (s: S.seq FStar.UInt8.t) (n start m: nat) : Tot dot_state (decreases m) =
    if m = 0 then { at = start; acc = S.empty; more = 1 } else dot_step s n (dot_run s n start (m - 1))
  let run_at (s: S.seq FStar.UInt8.t) (n start m: nat) : nat = (dot_run s n start m).at
  let run_more (s: S.seq FStar.UInt8.t) (n start m: nat) : nat = (dot_run s n start m).more
  let run_len (s: S.seq FStar.UInt8.t) (n start m: nat) : nat = S.length (dot_run s n start m).acc
  let run_byte (s: S.seq FStar.UInt8.t) (n start m: nat) (k: nat) : nat =
    let a = (dot_run s n start m).acc in if k < S.length a then S.index a k else 0
  let dots_at (s: S.seq FStar.UInt8.t) (n at: nat) : nat =
    if at <= n then FemuHostingDots.dots s (seg_end s n at) at 0 0 0 else 0

  let rec popped_is (a: S.seq nat) (n: nat{n <= S.length a}) (r: nat)
    : Lemma (requires r <= n /\ (n > 0 ==> r < n) /\ (r > 0 ==> S.index a r = 47)
                   /\ (forall (k: nat). r < k /\ k < n ==> S.index a k <> 47))
            (ensures popped a n == r) (decreases n) =
    if n <= 1 then () else if r = n - 1 then () else popped_is a (n - 1) r

  (* One kept segment: what run_* give after it. *)
  let run_put (s: S.seq FStar.UInt8.t) (n start m: nat)
    : Lemma (requires (let x = dot_run s n start m in x.more <> 0 /\ x.at <= n /\ dots_at s n x.at = 0))
            (ensures (let x = dot_run s n start m in
                      let e = seg_end s n x.at in
                      let l = run_len s n start m in
                      run_at s n start (m + 1) == (if e < n then e + 1 else x.at)
                   /\ run_more s n start (m + 1) == (if e < n then 1 else 0)
                   /\ run_len s n start (m + 1) == l + 1 + (e - x.at)
                   /\ (forall (k: nat). {:pattern (run_byte s n start (m + 1) k)}
                        (k < l ==> run_byte s n start (m + 1) k == run_byte s n start m k)
                     /\ (k = l ==> run_byte s n start (m + 1) k == 47)
                     /\ (l < k /\ k <= l + (e - x.at) ==>
                         run_byte s n start (m + 1) k == seg_byte s x.at e (x.at + (k - l - 1)))))) = ()

  (* `assert`, whose name is a macro in C. *)
  let holds (p: prop) : Lemma (requires p) (ensures p) = ()

  (* One dot segment, after which `r` bytes of the path are left. *)
  let run_dot (s: S.seq FStar.UInt8.t) (n start m: nat) (l r: FStar.SizeT.t)
    : Lemma (requires (let x = dot_run s n start m in
                       let d = dots_at s n x.at in
                       let l = FStar.SizeT.v l in
                       let r = FStar.SizeT.v r in
                       x.more <> 0 /\ x.at <= n /\ d <> 0 /\ l == run_len s n start m /\ r <= l
                    /\ (d <> 2 ==> r == l) /\ (d = 2 /\ l > 0 ==> r < l)
                    /\ (d = 2 /\ r > 0 ==> run_byte s n start m r == 47)
                    /\ (forall (k: FStar.SizeT.t). d = 2 /\ r < FStar.SizeT.v k /\ FStar.SizeT.v k < l ==>
                                                   run_byte s n start m (FStar.SizeT.v k) <> 47)))
            (ensures (let x = dot_run s n start m in
                      let e = seg_end s n x.at in
                      let r = FStar.SizeT.v r in
                      run_at s n start (m + 1) == (if e < n then e + 1 else x.at)
                   /\ run_more s n start (m + 1) == (if e < n then 1 else 0)
                   /\ run_len s n start (m + 1) == (if e = n then r + 1 else r)
                   /\ (forall (k: nat). {:pattern (run_byte s n start (m + 1) k)}
                        (k < r ==> run_byte s n start (m + 1) k == run_byte s n start m k)
                     /\ (k = r /\ e = n ==> run_byte s n start (m + 1) k == 47)))) =
    let x = dot_run s n start m in
    if dots_at s n x.at = 2 then begin
      let aux (k: nat) : Lemma (FStar.SizeT.v r < k /\ k < S.length x.acc ==> S.index x.acc k <> 47) =
        if FStar.SizeT.v r < k && k < S.length x.acc then begin
          FStar.SizeT.fits_lte k (FStar.SizeT.v l);
          holds (run_byte s n start m (FStar.SizeT.v (FStar.SizeT.uint_to_t k)) <> 47)
        end in
      FStar.Classical.forall_intro aux;
      popped_is x.acc (S.length x.acc) (FStar.SizeT.v r)
    end

  (* A path that is done stays as it is. *)
  let rec run_done (s: S.seq FStar.UInt8.t) (n start m top: nat)
    : Lemma (requires m <= top /\ run_more s n start m == 0)
            (ensures dot_run s n start top == dot_run s n start m) (decreases top - m) =
    if m < top then run_done s n start (m + 1) top
); /* (the `;` ends the block for scripts/check-proved-c.py) */
#define HP_SEG_END(s, n, i) \
  ((_specint)_inline_pulse(FemuHostingPath.seg_end (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(i))))
#define HP_DOTTED(s, n, i) \
  ((_Bool)_inline_pulse(FemuHostingPath.dotted (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(i)) = 1))
#define HP_KEPT_AT(s, n, k) ((_specint)_inline_pulse(FemuHostingPath.kept_at (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(k))))
#define HP_KEPT_BYTE(s, n, k) \
  ((_specint)_inline_pulse(FemuHostingPath.kept_byte (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(k))))
#define HP_NEXT_KEPT(s, n, i) \
  ((_specint)_inline_pulse(FemuHostingPath.next_kept (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(i))))
#define HP_SEG_BYTE(s, lo, hi, k) \
  ((_specint)_inline_pulse(FemuHostingPath.seg_byte (reveal val_##s) (SizeT.v $(lo)) (SizeT.v $(hi)) (SizeT.v $(k))))
/* The byte the segment [lo, hi) puts at `j` of the output when its '/' stands at `at`. */
#define HP_SEG_OUT(s, lo, hi, at, j) \
  ((_specint)_inline_pulse(FemuHostingPath.seg_byte (reveal val_##s) (SizeT.v $(lo)) (SizeT.v $(hi)) \
                           (SizeT.v $(lo) + (SizeT.v $(j) - SizeT.v $(at) - 1))))
/* The state after `m` segments. */
#define HP_RUN(f, s, n, start, m) \
  ((_specint)_inline_pulse(FemuHostingPath.f (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(m))))
#define HP_RUN_BYTE(s, n, start, m, k) \
  ((_specint)_inline_pulse(FemuHostingPath.run_byte (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(m)) \
                           (SizeT.v $(k))))
#define HP_RUN_NEXT(f, s, n, start, m) \
  ((_specint)_inline_pulse(FemuHostingPath.f (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(m) + 1)))
#define HP_RUN_NEXT_BYTE(s, n, start, m, k) \
  ((_specint)_inline_pulse(FemuHostingPath.run_byte (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(m) + 1) \
                           (SizeT.v $(k))))
/* The whole answer: a path of n bytes has at most n + 1 segments. */
#define HP_NORMAL_LEN(s, n, start) \
  ((_specint)_inline_pulse(FemuHostingPath.run_len (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(n) + 1)))
#define HP_NORMAL_BYTE(s, n, start, k) \
  ((_specint)_inline_pulse(FemuHostingPath.run_byte (reveal val_##s) (SizeT.v $(n)) (SizeT.v $(start)) (SizeT.v $(n) + 1) \
                           (SizeT.v $(k))))

/* Whether a path may stand in a Location header: no control, space or DEL. */
static inline bool hosting_path_printable(_array const uint8_t *s, size_t len)
  _requires(len == s._length)
  _ensures(return == _forall(size_t k, k < len ==> (s[k] > 32 && s[k] != 127)))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len == s._length)
    _invariant(_forall(size_t k, k < i ==> (s[k] > 32 && s[k] != 127)))
    _decreases(len - i)
  {
    if (s[i] <= 32U || s[i] == 127U) return false;
    i = i + 1U;
  }
  return true;
}

/* The end of the path segment at `at`: the next '/' or '\', or `len`. */
static inline size_t hosting_segment_end(_array const uint8_t *s, size_t len, size_t at)
  _requires(at <= len && len == s._length)
  _ensures(at <= return && return <= len && (_specint)return == HP_SEG_END(s, len, at))
  _ensures(_forall(size_t k, (at <= k && k < return) ==> (s[k] != 47 && s[k] != 92)))
{
  size_t i = at;
  while (i < len)
    _invariant(at <= i && i <= len && len == s._length)
    _invariant(HP_SEG_END(s, len, i) == HP_SEG_END(s, len, at))
    _invariant(_forall(size_t k, (at <= k && k < i) ==> (s[k] != 47 && s[k] != 92)))
    _decreases(len - i)
  {
    if (s[i] == 47U || s[i] == 92U) return i;
    i = i + 1U;
  }
  return i;
}

/* Whether some segment of the path from `from` on is `.` or `..`, plain or percent-encoded. */
static inline bool hosting_has_dot_segment(_array const uint8_t *s, size_t len, size_t from)
  _requires(from <= len && len == s._length)
  _ensures(return == HP_DOTTED(s, len, from))
{
  size_t at = from;
  bool more = true;
  while (more)
    _invariant(from <= at && at <= len && len == s._length)
    _invariant(more ==> (HP_DOTTED(s, len, at) == HP_DOTTED(s, len, from)))
    _invariant(!more ==> !HP_DOTTED(s, len, from))
    _decreases((_specint)(len - at) + (more ? 1 : 0))
  {
    size_t end = hosting_segment_end(s, len, at);
    if (hosting_seg_dots(s, at, end) != 0U) return true;
    if (end < len) at = end + 1U;
    else more = false;
  }
  return false;
}

/* What a dot segment leaves of the path written into out[0, at): everything for `.` (`dots` 1), and for `..` (2) the part
 * in front of the last segment, up to its '/' (0 when there is none). */
static inline size_t hosting_pop_segment(_array const uint8_t *out, size_t out_len, size_t at, uint32_t dots)
  _requires(out_len == out._length && at <= out_len)
  _ensures(return <= at && (dots != 2 ==> return == at))
  _ensures((dots == 2 && at > 0) ==> return < at)
  _ensures((dots == 2 && return > 0) ==> out[return] == 47)
  _ensures(_forall(size_t k, (dots == 2 && return < k && k < at) ==> out[k] != 47))
{
  (void)out_len;
  if (dots != 2U || at == 0U) return at;
  size_t i = at - 1U;
  while (i > 0U)
    _invariant(out_len == out._length && i < at && at <= out_len)
    _invariant(_forall(size_t k, (i < k && k < at) ==> out[k] != 47))
    _decreases(i)
  {
    if (out[i] == 47U) return i;
    i = i - 1U;
  }
  return 0U;
}

/* The byte at `k` of the segment [lo, hi), where the digits of a whole `%XX` escape are written in upper case. */
static inline uint8_t hosting_segment_byte(_array const uint8_t *s, size_t lo, size_t hi, size_t k)
  _requires(lo <= k && k < hi && hi <= s._length)
  _ensures((_specint)return == HP_SEG_BYTE(s, lo, hi, k) && (return == s[k] || return >= 65))
{
  uint8_t c = s[k];
  if (c < 97U || c > 102U || k == lo) return c;
  if (s[k - 1U] == 37U) {
    if (hi - k > 1U && hosting_hex_value(s[k + 1U]) >= 0) return (uint8_t)(c - 32U);
    return c;
  }
  if (k - lo >= 2U && s[k - 2U] == 37U && hosting_hex_value(s[k - 1U]) >= 0) return (uint8_t)(c - 32U);
  return c;
}

/* Writes '/' and the segment [lo, hi) of `s` at out[at], and returns the end. What stood before `at` stays. */
static inline size_t hosting_put_segment(_array const uint8_t *s, size_t lo, size_t hi, _array uint8_t *out,
                                         size_t out_len, size_t at)
  _requires(lo <= hi && hi <= s._length && out_len == out._length && at < out_len && hi - lo < out_len - at)
  _preserves_value(out._length)
  _ensures(return <= out_len && return == at + 1 + (hi - lo) && out[at] == 47)
  _ensures(_forall(size_t j, (at < j && j < return) ==> (_specint)out[j] == HP_SEG_OUT(s, lo, hi, at, j)))
  _ensures(_forall(size_t k, k < at ==> out[k] == _old(out[k])))
{
  (void)out_len;
  out[at] = 47U;
  size_t w = at + 1U;
  size_t i = lo;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length && out_len == out._length && at < out_len && hi - lo < out_len - at)
    _invariant(w == at + 1 + (i - lo) && out[at] == 47)
    _invariant(_forall(size_t j, (at < j && j < w) ==> (_specint)out[j] == HP_SEG_OUT(s, lo, hi, at, j)))
    _invariant(_forall(size_t k, k < at ==> out[k] == _old(out[k])))
    _decreases(hi - i)
  {
    out[w] = hosting_segment_byte(s, lo, hi, i);
    w = w + 1U;
    i = i + 1U;
  }
  return w;
}

/* Where the first segment of a path starts: behind one leading slash of either kind. */
static inline size_t hosting_path_start(_array const uint8_t *s, size_t len)
  _requires(len == s._length)
  _ensures((len > 0 && (s[0] == 47 || s[0] == 92)) ==> return == 1)
  _ensures(!(len > 0 && (s[0] == 47 || s[0] == 92)) ==> return == 0)
{
  if (len == 0U) return 0U;
  if (s[0] == 47U || s[0] == 92U) return 1U;
  return 0U;
}

/* Handles the segment [at, end), the one after the first `m` from `start` on: puts it behind the `n` bytes that are
 * written, or drops one for `..`, and returns how many bytes are written then. */
static inline size_t hosting_dot_step(_array const uint8_t *s, size_t len, size_t start, size_t m, size_t at, size_t end,
                                      _array uint8_t *out, size_t out_len, size_t n)
  _requires(len == s._length && out_len == out._length && out_len > len && out_len - len >= 2)
  _requires(at <= end && end <= len && n <= at && m <= len && start <= len && (_specint)end == HP_SEG_END(s, len, at))
  _requires(HP_RUN(run_at, s, len, start, m) == at && HP_RUN(run_len, s, len, start, m) == n)
  _requires(HP_RUN(run_more, s, len, start, m) == 1)
  _requires(_forall(size_t k, k < n ==> (_specint)out[k] == HP_RUN_BYTE(s, len, start, m, k)))
  _preserves_value(out._length)
  _ensures(return <= end + 1 && HP_RUN_NEXT(run_len, s, len, start, m) == return)
  _ensures(HP_RUN_NEXT(run_at, s, len, start, m) == (end < len ? (_specint)end + 1 : (_specint)at))
  _ensures(HP_RUN_NEXT(run_more, s, len, start, m) == (end < len ? 1 : 0))
  _ensures(_forall(size_t k, k < return ==> (_specint)out[k] == HP_RUN_NEXT_BYTE(s, len, start, m, k)))
{
  (void)start;
  (void)m;
  uint32_t dots = hosting_seg_dots(s, at, end);
  if (dots == 0U) {
    _ghost_stmt(FemuHostingPath.run_put (reveal val_s) (SizeT.v $(len)) (SizeT.v $(start)) (SizeT.v $(m)));
    return hosting_put_segment(s, at, end, out, out_len, n);
  }
  size_t rest = hosting_pop_segment(out, out_len, n, dots);
  _ghost_stmt(FemuHostingPath.run_dot (reveal val_s) (SizeT.v $(len)) (SizeT.v $(start)) (SizeT.v $(m)) $(n) $(rest));
  if (end < len) return rest;
  out[rest] = 47U;
  return rest + 1U;
}

/* Writes the path of the segments from `start` on with its `.` and `..` segments resolved (FemuHostingPath.dot_run, RFC
 * 3986 section 5.2.4) and returns its length: every kept segment stands behind a '/', `..` drops the segment before it,
 * and a path that ends with a dot segment ends with '/'. */
static inline size_t hosting_dot_normalize(_array const uint8_t *s, size_t len, size_t start, _array uint8_t *out,
                                           size_t out_len)
  _requires(len == s._length && out_len == out._length && start <= len && start <= 1)
  _requires(out_len > len && out_len - len >= 2)
  _preserves_value(out._length)
  _ensures(return <= len + 1 && (_specint)return == HP_NORMAL_LEN(s, len, start))
  _ensures(_forall(size_t k, k < return ==> (_specint)out[k] == HP_NORMAL_BYTE(s, len, start, k)))
{
  size_t at = start;
  size_t n = 0U;
  size_t m = 0U;
  bool more = true;
  while (more)
    _invariant(len == s._length && out_len == out._length && out_len > len && out_len - len >= 2)
    _invariant(at <= len && n <= len + 1 && m <= len + 1 && start <= len)
    _invariant(more ==> (n <= at && m <= at))
    _invariant(HP_RUN(run_at, s, len, start, m) == at && HP_RUN(run_len, s, len, start, m) == n)
    _invariant(HP_RUN(run_more, s, len, start, m) == (more ? 1 : 0))
    _invariant(_forall(size_t k, k < n ==> (_specint)out[k] == HP_RUN_BYTE(s, len, start, m, k)))
    _decreases((_specint)(len - at) + (more ? 1 : 0))
  {
    size_t end = hosting_segment_end(s, len, at);
    n = hosting_dot_step(s, len, start, m, at, end, out, out_len, n);
    m = m + 1U;
    if (end < len) at = end + 1U;
    else more = false;
  }
  _ghost_stmt(FemuHostingPath.run_done (reveal val_s) (SizeT.v $(len)) (SizeT.v $(start)) (SizeT.v $(m)) (SizeT.v $(len) + 1));
  return n;
}

/* Copies a path without the '/' that directly follow another one, and returns the length. */
static inline size_t hosting_single_slashes(_array const uint8_t *s, size_t len, _array uint8_t *out, size_t out_len)
  _requires(len == s._length && out_len == out._length && len <= out_len)
  _preserves_value(out._length)
  _ensures(return <= len && HP_KEPT_AT(s, len, return) == len)
  _ensures(_forall(size_t k, k < return ==> (HP_KEPT_AT(s, len, k) < len && (_specint)out[k] == HP_KEPT_BYTE(s, len, k))))
{
  (void)out_len;
  size_t n = 0U;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && n <= i && len == s._length && out_len == out._length && len <= out_len)
    _invariant(HP_KEPT_AT(s, len, n) == HP_NEXT_KEPT(s, len, i))
    _invariant(_forall(size_t k, k < n ==> (HP_KEPT_AT(s, len, k) < len && (_specint)out[k] == HP_KEPT_BYTE(s, len, k))))
    _decreases(len - i)
  {
    uint8_t c = s[i];
    bool repeated = c == 47U && i > 0U && s[i - 1U] == 47U;
    if (!repeated) {
      out[n] = c;
      n = n + 1U;
    }
    i = i + 1U;
  }
  return n;
}

/* Arguments are plain names: PAL does not take a parenthesized size_t in a contract. */
#define HP_HTML(s, n) (n >= 5 && s[n - 5] == 46 && s[n - 4] == 104 && s[n - 3] == 116 && s[n - 2] == 109 && s[n - 1] == 108)
#define HP_INDEX(s, n) (n >= 6 && s[n - 6] == 47 && s[n - 5] == 105 && s[n - 4] == 110 && s[n - 3] == 100 && \
                        s[n - 2] == 101 && s[n - 1] == 120)
/* Whether a path ends with `.html`. */
static inline bool hosting_ends_html(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == HP_HTML(s, n))
{
  if (n < 5U) return false;
  return s[n - 5U] == 46U && s[n - 4U] == 104U && s[n - 3U] == 116U && s[n - 2U] == 109U && s[n - 1U] == 108U;
}

/* Whether the first `n` bytes of a path end with `/index`. */
static inline bool hosting_ends_index(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == HP_INDEX(s, n))
{
  if (n < 6U) return false;
  return s[n - 6U] == 47U && s[n - 5U] == 105U && s[n - 4U] == 110U && s[n - 3U] == 100U && s[n - 2U] == 101U &&
         s[n - 1U] == 120U;
}

/* The answer when the file of `kind` (0 the path itself, 1 its index.html, 2 the path with .html) exists for a path of
 * `n` bytes: 0 serves it, 1 redirects to the first `keep` bytes of the path, 2 to those bytes and a '/'. `trailing`: it
 * ends with '/'; `index`: with `/index`; `html`: with `.html`, `index_html`: with `/index.html`. `slash` is
 * trailingSlash (-1 unset). */
static inline uint8_t hosting_static_answer(size_t n, bool trailing, bool index, bool html, bool index_html, bool clean,
                                            int slash, int kind, _out size_t *keep)
  _requires(kind >= 0 && kind <= 2 && slash >= -1 && slash <= 1)
  _requires((trailing ==> n >= 1) && (index ==> n >= 6) && (html ==> n >= 5) && (index_html ==> (html && n >= 11)))
  _ensures(return <= 2 && *keep <= n && (return == 0 ==> *keep == n))
  _ensures((kind == 0 && !(clean && html)) ==> return == 0)
  _ensures((kind == 0 && clean && html) ==>
           (*keep == (index_html ? n - 11 : n - 5) && return == ((slash == 1 || *keep == 0) ? 2 : 1)))
  _ensures((kind != 0 && n == 1) ==> return == 0)
  _ensures((kind != 0 && n != 1 && trailing && slash == 0) ==> (return == 1 && *keep == n - 1))
  _ensures((kind != 0 && n != 1 && !trailing && (slash == 1 || (kind == 1 && slash < 0 && !(clean && html)))) ==>
           (return == 2 && *keep == n))
  _ensures((kind != 0 && n != 1 && !(trailing && slash == 0) &&
            !(!trailing && (slash == 1 || (kind == 1 && slash < 0 && !(clean && html)))) && kind == 2 && index) ==>
           (*keep == n - 6 && return == (n == 6 ? 2 : 1)))
  _ensures((kind != 0 && n != 1 && !(trailing && slash == 0) &&
            !(!trailing && (slash == 1 || (kind == 1 && slash < 0 && !(clean && html)))) && !(kind == 2 && index)) ==>
           return == 0)
{
  *keep = n;
  int action = femu_hosting_redirect(clean && html, slash, trailing, kind);
  if (kind != 0 && n == 1U) return 0U;
  if (action == 2) {
    size_t cut = n - 5U;
    if (index_html) cut = n - 11U;
    *keep = cut;
    if (slash == 1 || cut == 0U) return 2U;
    return 1U;
  }
  if (action == 1) return 2U;
  if (action == -1) {
    *keep = n - 1U;
    return 1U;
  }
  if (kind == 2 && index) {
    *keep = n - 6U;
    if (n == 6U) return 2U;
    return 1U;
  }
  return 0U;
}

/* How many kinds of file a path may stand for (see hosting_static_answer): the .html one needs `cleanUrls`, and for a
 * path that ends with '/' also a `trailingSlash` setting. */
static inline int hosting_static_kinds(bool clean, bool trailing, int slash)
  _ensures(return == ((clean && !(trailing && slash < 0)) ? 3 : 2))
{
  if (!clean || (trailing && slash < 0)) return 2;
  return 3;
}

#endif
