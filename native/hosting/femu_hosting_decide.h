#ifndef FEMU_HOSTING_DECIDE_H
#define FEMU_HOSTING_DECIDE_H
/* Decisions of the Hosting server (femu_hosting.c) over scalars and bytes, proved with C-with-PAL
 * (scripts/verify-pal.sh). The server keeps the files, sockets, JSON walks and formatting; these choose what to do.
 * Callers pass C strings with their strlen. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

_include_pulse(FemuHostingDecide,
  (* File extensions: the last dot or slash of a path decides whether it has one. *)
  let sep (b: FStar.UInt8.t) = FStar.UInt8.v b = 46 || FStar.UInt8.v b = 47
  let no_sep_from (s: Seq.seq FStar.UInt8.t) (a: nat) : prop =
    forall (j: nat). (a <= j /\ j < Seq.length s) ==> not (sep (Seq.index s j))
  (* No dot that is not the first byte of a file name is followed only by bytes other than dots and slashes. *)
  let ext_none (s: Seq.seq FStar.UInt8.t) : prop =
    forall (k: nat). k < Seq.length s ==>
      ~(FStar.UInt8.v (Seq.index s k) == 46 /\ k > 0 /\ FStar.UInt8.v (Seq.index s (k - 1)) <> 47
        /\ no_sep_from s (k + 1))
  let no_sep_step (s: Seq.seq FStar.UInt8.t) (p: nat)
    : Lemma (requires p > 0 /\ p <= Seq.length s /\ no_sep_from s p /\ not (sep (Seq.index s (p - 1))))
            (ensures no_sep_from s (p - 1)) = ()
  let sep_at (s: Seq.seq FStar.UInt8.t) (q: nat)
    : Lemma (requires q < Seq.length s /\ sep (Seq.index s q)) (ensures sep (Seq.index s q)) = ()
  let ext_none_intro (s: Seq.seq FStar.UInt8.t) (p: nat)
    : Lemma (requires p <= Seq.length s /\ no_sep_from s p
                      /\ (p == 0 \/ (sep (Seq.index s (p - 1))
                          /\ (FStar.UInt8.v (Seq.index s (p - 1)) <> 46 \/ p == 1
                              \/ FStar.UInt8.v (Seq.index s (p - 2)) == 47))))
            (ensures ext_none s) =
    let one (k: nat) : Lemma (k < Seq.length s ==>
        ~(FStar.UInt8.v (Seq.index s k) == 46 /\ k > 0 /\ FStar.UInt8.v (Seq.index s (k - 1)) <> 47
          /\ no_sep_from s (k + 1))) =
      if k < Seq.length s && k + 1 < p then sep_at s (p - 1) else ()
    in
    FStar.Classical.forall_intro one
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_HD_NO_SEP_FROM(s, a) ((_Bool)_inline_pulse(FemuHostingDecide.no_sep_from (reveal val_##s) (SizeT.v $(a))))
#define FEMU_HD_EXT_NONE(s) ((_Bool)_inline_pulse(FemuHostingDecide.ext_none (reveal val_##s)))

#define FEMU_HD_LOWER(c) (((c) >= 65 && (c) <= 90) ? 32 + (c) : (c))
#define FEMU_HD_BLANK(c) ((c) == 32 || (c) == 9)
#define FEMU_HD_SPACE(c) ((c) == 32 || ((c) >= 9 && (c) <= 13))
#define FEMU_HD_HEX(c) (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 70) || ((c) >= 97 && (c) <= 102))
/* The constant comes first: PAL reads `(x) - 48` with a plain identifier `x` as a cast. */
#define FEMU_HD_HEXV(c) (((c) <= 57) ? 0 - 48 + (c) : ((c) <= 70) ? 0 - 55 + (c) : 0 - 87 + (c))
/* The bytes a decoded escape keeps encoded: `;/?:@&=+$,#`. */
#define FEMU_HD_RESERVED(c) ((c) == 59 || (c) == 47 || (c) == 63 || (c) == 58 || (c) == 64 || (c) == 38 || \
  (c) == 61 || (c) == 43 || (c) == 36 || (c) == 44 || (c) == 35)
/* The bytes a redirect location keeps as they are besides letters and digits: `;/?:@&=+$,#-_.!~*'()`. */
#define FEMU_HD_URI_MARK(c) (FEMU_HD_RESERVED(c) || (c) == 45 || (c) == 95 || (c) == 46 || (c) == 33 || \
  (c) == 126 || (c) == 42 || (c) == 39 || (c) == 40 || (c) == 41)
#define FEMU_HD_ALNUM(c) (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122))
/* The bytes a local rewrite target may not hold: `/\?#`, space, CR and LF. */
#define FEMU_HD_TARGET_STOP(c) ((c) == 47 || (c) == 92 || (c) == 63 || (c) == 35 || (c) == 32 || (c) == 13 || (c) == 10)
#define FEMU_HD_SEP(c) ((c) == 46 || (c) == 47)
#define FEMU_HD_SESSION_AT(s, k) ((s)[k] == 95 && (s)[(k) + 1] == 95 && (s)[(k) + 2] == 115 && (s)[(k) + 3] == 101 && \
  (s)[(k) + 4] == 115 && (s)[(k) + 5] == 115 && (s)[(k) + 6] == 105 && (s)[(k) + 7] == 111 && (s)[(k) + 8] == 110)

/* Whether `a` and `b` are equal ignoring ASCII case (strcasecmp on text without NUL). */
static inline bool hosting_ieq(_array const uint8_t *a, size_t alen, _array const uint8_t *b, size_t blen)
  _requires(a._length == alen && b._length == blen)
  _ensures(return == (alen == blen && _forall(size_t k, k < alen ==> FEMU_HD_LOWER(a[k]) == FEMU_HD_LOWER(b[k]))))
{
  if (alen != blen) return false;
  size_t k = 0U;
  while (k < alen)
    _invariant(a._length == alen && b._length == blen && alen == blen && k <= alen)
    _invariant(_forall(size_t j, j < k ==> FEMU_HD_LOWER(a[j]) == FEMU_HD_LOWER(b[j])))
    _decreases(alen - k)
  {
    uint8_t x = a[k];
    uint8_t y = b[k];
    if (x >= 65U && x <= 90U) x = (uint8_t)(x + 32U);
    if (y >= 65U && y <= 90U) y = (uint8_t)(y + 32U);
    if (x != y) return false;
    k = k + 1U;
  }
  return true;
}

/* Whether `a` and `b` are the same bytes. */
static inline bool hosting_bytes_eq(_array const uint8_t *a, size_t alen, _array const uint8_t *b, size_t blen)
  _requires(a._length == alen && b._length == blen)
  _ensures(return == (alen == blen && _forall(size_t k, k < alen ==> a[k] == b[k])))
{
  if (alen != blen) return false;
  size_t k = 0U;
  while (k < alen)
    _invariant(a._length == alen && b._length == blen && alen == blen && k <= alen)
    _invariant(_forall(size_t j, j < k ==> a[j] == b[j]))
    _decreases(alen - k)
  {
    if (a[k] != b[k]) return false;
    k = k + 1U;
  }
  return true;
}

/* Where a response header goes in a table of `count` (found at `i`, the first equal name or `count`) with room for
 * 128: 0 replace entry `i`, 1 append, 2 drop (the table is full). */
static inline uint8_t hosting_field_slot(size_t i, size_t count)
  _requires(i <= count)
  _ensures(return == (i == 128 ? 2 : i == count ? 1 : 0))
{
  if (i == 128U) return 2U;
  if (i == count) return 1U;
  return 0U;
}

/* The first index in [lo, hi) whose byte is none of `a`, `b`, `c`, or `hi`. */
static inline size_t hosting_skip_any(_array const uint8_t *s, size_t lo, size_t hi, uint8_t a, uint8_t b, uint8_t c)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> (s[return] != a && s[return] != b && s[return] != c))
  _ensures(_forall(size_t k, (lo <= k && k < return) ==> (s[k] == a || s[k] == b || s[k] == c)))
{
  size_t at = lo;
  while (at < hi)
    _invariant(lo <= at && at <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (lo <= k && k < at) ==> (s[k] == a || s[k] == b || s[k] == c)))
    _decreases(hi - at)
  {
    uint8_t x = s[at];
    if (x != a && x != b && x != c) return at;
    at = at + 1U;
  }
  return hi;
}

/* The first index in [lo, hi) holding `a` or `b`, or `hi`. */
static inline size_t hosting_find_either(_array const uint8_t *s, size_t lo, size_t hi, uint8_t a, uint8_t b)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> (s[return] == a || s[return] == b))
  _ensures(_forall(size_t k, (lo <= k && k < return) ==> (s[k] != a && s[k] != b)))
{
  size_t at = lo;
  while (at < hi)
    _invariant(lo <= at && at <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (lo <= k && k < at) ==> (s[k] != a && s[k] != b)))
    _decreases(hi - at)
  {
    uint8_t x = s[at];
    if (x == a || x == b) return at;
    at = at + 1U;
  }
  return hi;
}

/* Whether the cookie item [lo, end) is `name=...`. */
static inline bool hosting_cookie_is(_array const uint8_t *s, size_t lo, size_t end, _array const uint8_t *name,
                                     size_t len)
  _requires(lo <= end && end <= s._length && name._length == len)
  _ensures(return == (end - lo > len && _forall(size_t j, j < len ==> s[lo + j] == name[j]) && s[lo + len] == 61))
{
  if (end - lo <= len) return false;
  size_t j = 0U;
  while (j < len)
    _invariant(lo <= end && end <= s._length && name._length == len && end - lo > len && j <= len)
    _invariant(_forall(size_t k, k < j ==> s[lo + k] == name[k]))
    _decreases(len - j)
  {
    if (s[lo + j] != name[j]) return false;
    j = j + 1U;
  }
  return s[lo + len] == 61U;
}

/* Whether the cookie item [lo, end) starts with the name `__session` and has more after it. */
static inline bool hosting_session_name(_array const uint8_t *s, size_t lo, size_t end)
  _requires(lo <= end && end <= s._length)
  _ensures(return == (end - lo > 9 && FEMU_HD_SESSION_AT(s, lo)))
{
  if (end - lo <= 9U) return false;
  return FEMU_HD_SESSION_AT(s, lo);
}

/* The entity an HTML page writes for byte `c`: 0 itself, 1 `&amp;`, 2 `&lt;`, 3 `&gt;`, 4 `&quot;`, 5 `&#39;`. */
static inline uint8_t hosting_html_escape(uint8_t c)
  _ensures(return == (c == 38 ? 1 : c == 60 ? 2 : c == 62 ? 3 : c == 34 ? 4 : c == 39 ? 5 : 0))
{
  if (c == 38U) return 1U;
  if (c == 60U) return 2U;
  if (c == 62U) return 3U;
  if (c == 34U) return 4U;
  if (c == 39U) return 5U;
  return 0U;
}

/* Whether a configured header is left out of a strict answer. `kind`: 1 Content-Encoding, 2 Cache-Control, else
 * another name. Content-Encoding is the server's; a 304 keeps only Cache-Control; a preflight 200 drops it. */
static inline bool hosting_custom_skip(bool strict_key, uint8_t kind, int32_t status, bool options)
  _ensures(return == (strict_key && (kind == 1 || (status == 304 && kind != 2) ||
                                     (kind == 2 && status == 200 && options))))
{
  if (!strict_key) return false;
  if (kind == 1U) return true;
  if (status == 304 && kind != 2U) return true;
  return kind == 2U && status == 200 && options;
}

/* The reason phrase of a status: 1 OK, 2 Moved Permanently, 3 Found, 4 Not Found, 5 Service Unavailable, 0 none. */
static inline uint8_t hosting_status_reason(int32_t status)
  _ensures(return == (status == 200 ? 1 : status == 301 ? 2 : status == 302 ? 3 : status == 404 ? 4 :
                      status == 503 ? 5 : 0))
{
  if (status == 200) return 1U;
  if (status == 301) return 2U;
  if (status == 302) return 3U;
  if (status == 404) return 4U;
  if (status == 503) return 5U;
  return 0U;
}

/* The headers a strict answer adds: bit 1 Accept-Ranges, bit 2 Vary, bit 4 the Vary of a localized site. */
static inline uint8_t hosting_respond_headers(bool strict, int32_t status, bool i18n)
  _ensures(return < 8)
  _ensures((return % 2 == 1) == (strict && status != 503 && status != 304))
  _ensures((return / 2 % 2 == 1) == (strict && status != 503 && status != 400))
  _ensures((return / 4 == 1) == (strict && status != 503 && status != 400 && i18n &&
                                 (status < 300 || status == 304 || status >= 400)))
{
  if (!strict || status == 503) return 0U;
  uint8_t bits = 0U;
  if (status != 304) bits = 1U;
  if (status != 400) {
    bits = (uint8_t)(bits + 2U);
    if (i18n && (status < 300 || status == 304 || status >= 400)) bits = (uint8_t)(bits + 4U);
  }
  return bits;
}

/* A strict answer may be compressed when the file is at most 32 MiB. */
static inline bool hosting_gzip_candidate(bool strict, size_t len)
  _ensures(return == (strict && len <= 33554432))
{
  return strict && len <= 33554432U;
}

/* The file is read into memory (to compress it, or to hash and send it at once) rather than streamed. */
static inline bool hosting_buffer_body(bool gzip, bool head, bool ranged, size_t len)
  _ensures(return == (gzip || (!head && !ranged && len <= 33554432)))
{
  return gzip || (!head && !ranged && len <= 33554432U);
}

/* A strict 200 for an unchanged file answers 304: by If-None-Match when given, else by If-Modified-Since. */
static inline bool hosting_not_modified(bool strict, int32_t status, bool has_match, bool etag_match, bool parsed,
                                        int64_t mtime, int64_t date)
  _ensures(return == (strict && status == 200 && (has_match ? etag_match : (parsed && mtime <= date))))
{
  if (!strict || status != 200) return false;
  if (has_match) return etag_match;
  return parsed && mtime <= date;
}

/* The emulator profile answers 304 for a rewritten file whose tag matches or that is older than If-Modified-Since. */
static inline bool hosting_lenient_not_modified(bool strict, bool rewritten, bool tag_given, bool tag_same, bool parsed,
                                                int64_t mtime, int64_t date)
  _ensures(return == (!strict && rewritten && ((tag_given && tag_same) || (parsed && mtime < date))))
{
  if (strict || !rewritten) return false;
  if (tag_given && tag_same) return true;
  return parsed && mtime < date;
}

/* Whether the first `n` bytes of a media type end in `+json` and fit a buffer of `cap`. */
static inline bool hosting_plus_json(_array const uint8_t *s, size_t n, size_t cap)
  _requires(n <= s._length)
  _ensures(return == (n >= 5 && n < cap && s[n - 5] == 43 && s[n - 4] == 106 && s[n - 3] == 115 &&
                      s[n - 2] == 111 && s[n - 1] == 110))
{
  if (n < 5U || n >= cap) return false;
  return s[n - 5U] == 43U && s[n - 4U] == 106U && s[n - 3U] == 115U && s[n - 2U] == 111U && s[n - 1U] == 110U;
}

/* The Content-Type of a strict answer from the base media type: 1 text/javascript, 2 image/x-icon, 3 the base type
 * without parameters (JSON), 4 text/plain (an unknown, uncompressible type that is not Brotli), 0 as found. */
static inline uint8_t hosting_type_choice(bool js, bool icon, bool json, bool plus_json, bool octet, bool vary, bool br)
  _ensures(return == (js ? 1 : icon ? 2 : (json || plus_json) ? 3 : (octet && !vary && !br) ? 4 : 0))
{
  if (js) return 1U;
  if (icon) return 2U;
  if (json || plus_json) return 3U;
  if (octet && !vary && !br) return 4U;
  return 0U;
}

/* The rest of a file is sent from the descriptor when nothing was read into memory and there is a body. */
static inline bool hosting_stream_file(bool has_data, bool head, size_t len)
  _ensures(return == (!has_data && !head && len != 0))
{
  return !has_data && !head && len != 0U;
}

/* Which localized candidate is tried at step `k` of pass `pass`: 0 `<lang>_<country>`, 1 `<lang>_ALL`, 2 `<lang>`. */
static inline uint8_t hosting_lang_candidate(uint32_t k, uint32_t pass)
  _requires(k <= pass && pass <= 1)
  _ensures(return == (k == 1 ? 2 : pass == 1 ? 1 : 0))
{
  if (k == 1U) return 2U;
  if (pass == 1U) return 1U;
  return 0U;
}

/* Whether `n` printed bytes (snprintf returned `n`) and `reserve` more fit in `room`; `reserve` 1 is the NUL. */
static inline bool hosting_fits(int64_t n, size_t reserve, size_t room)
  _requires(room <= 4611686018427387904 && reserve <= 1024)
  _ensures(return == (n >= 0 && (_specint)n + (_specint)reserve <= (_specint)room))
{
  if (n < 0 || reserve > room) return false;
  return n <= (int64_t)(room - reserve);
}

/* What an ignore pattern decides for an asset: `match` from the matcher, 0 no match (go on), -1 ignored (missing),
 * -2 the matcher failed. */
static inline int32_t hosting_ignore_verdict(int32_t match)
  _ensures(return == (match == 0 ? 0 : match < 0 ? -2 : -1))
{
  if (match == 0) return 0;
  if (match < 0) return -2;
  return -1;
}

/* What a missing ignore pattern means: a non-string configured entry is skipped (true); otherwise the asset is
 * missing. */
static inline bool hosting_ignore_skips(size_t i, bool is_string)
  _ensures(return == (i >= 3 && !is_string))
{
  return i >= 3U && !is_string;
}

/* The character joining a redirect target and its query: 0 none, 1 `?`, 2 `&` (the target has a query). */
static inline uint8_t hosting_query_joiner(bool has_query, bool raw_query, bool target_query)
  _ensures(return == ((has_query || raw_query) ? (target_query ? 2 : 1) : 0))
{
  if (!has_query && !raw_query) return 0U;
  if (target_query) return 2U;
  return 1U;
}

/* Whether a redirect location keeps byte `c` as it is (else it is percent-encoded): always for a target that was not
 * configured and for the query of a strict answer, else letters, digits and URI marks. */
static inline bool hosting_redirect_keeps(uint8_t c, bool configured, bool query, bool strict)
  _ensures(return == (!configured || (query && strict) || FEMU_HD_ALNUM(c) || FEMU_HD_URI_MARK(c)))
{
  if (!configured || (query && strict)) return true;
  return FEMU_HD_ALNUM(c) || FEMU_HD_URI_MARK(c);
}

/* Whether the response head line [lo, nl] is the blank line `\r\n` that ends it. */
static inline bool hosting_head_end(_array const uint8_t *s, size_t lo, size_t nl)
  _requires(lo <= nl && nl < s._length)
  _ensures(return == (nl == lo + 1 && s[lo] == 13))
{
  return nl == lo + 1U && s[lo] == 13U;
}

/* Whether a local rewrite target holds none of FEMU_HD_TARGET_STOP (and, when `nonempty`, at least one byte). */
static inline bool hosting_target_ok(_array const uint8_t *s, size_t len, bool nonempty)
  _requires(s._length == len)
  _ensures(return == ((!nonempty || len > 0) && _forall(size_t k, k < len ==> !FEMU_HD_TARGET_STOP(s[k]))))
{
  if (nonempty && len == 0U) return false;
  size_t k = 0U;
  while (k < len)
    _invariant(s._length == len && k <= len)
    _invariant(_forall(size_t j, j < k ==> !FEMU_HD_TARGET_STOP(s[j])))
    _decreases(len - k)
  {
    if (FEMU_HD_TARGET_STOP(s[k])) return false;
    k = k + 1U;
  }
  return true;
}

/* Whether `extra` more entries fit after `used` in a table of `max`. */
static inline bool hosting_room(size_t used, size_t extra, size_t max)
  _requires(extra <= 64)
  _ensures(return == ((_specint)used + (_specint)extra <= (_specint)max))
{
  if (used > max) return false;
  return max - used >= extra;
}

/* How many sites a configuration has: the array length, or 1 for one object. */
static inline size_t hosting_site_count(bool multi, size_t count)
  _ensures(return == (multi ? count : 1))
{
  if (multi) return count;
  return 1U;
}

/* Opening a site root fails the start unless the directory is just missing (an empty site). */
static inline bool hosting_root_failed(int32_t fd, bool missing)
  _ensures(return == (fd < 0 && !missing))
{
  return fd < 0 && !missing;
}

/* The index after any leading `./` pairs. */
static inline size_t hosting_skip_dot_slash(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return <= len && return % 2 == 0)
  _ensures(_forall(size_t k, k < return ==> s[k] == (k % 2 == 0 ? 46 : 47)))
  _ensures(!(return + 2 <= len && s[return] == 46 && s[return + 1] == 47))
{
  size_t at = 0U;
  while (at < len && len - at >= 2U && s[at] == 46U && s[at + 1U] == 47U)
    _invariant(s._length == len && at <= len && at % 2 == 0)
    _invariant(_forall(size_t k, k < at ==> s[k] == (k % 2 == 0 ? 46 : 47)))
    _decreases(len - at)
  {
    at = at + 2U;
  }
  return at;
}

/* How much of a file to read next: what is left, at most a chunk. */
static inline size_t hosting_chunk_want(size_t len, size_t pos, size_t cap)
  _requires(pos < len)
  _ensures(return == (len - pos < cap ? len - pos : cap))
{
  if (len - pos < cap) return len - pos;
  return cap;
}

/* What a pread result means: 0 bytes arrived, 1 retry (EINTR), 2 stop (end of file or another error). */
static inline uint8_t hosting_read_step(int64_t got, bool interrupted)
  _ensures(return == (got > 0 ? 0 : (got < 0 && interrupted) ? 1 : 2))
{
  if (got > 0) return 0U;
  if (got < 0 && interrupted) return 1U;
  return 2U;
}

/* A file path under a site root: not empty, not ending in `/`, no backslash. */
static inline bool hosting_open_path_ok(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == (len > 0 && s[len - 1] != 47 && _forall(size_t k, k < len ==> s[k] != 92)))
{
  if (len == 0U || s[len - 1U] == 47U) return false;
  size_t k = 0U;
  while (k < len)
    _invariant(s._length == len && k <= len && len > 0)
    _invariant(_forall(size_t j, j < k ==> s[j] != 92))
    _decreases(len - k)
  {
    if (s[k] == 92U) return false;
    k = k + 1U;
  }
  return true;
}

/* A path part `.` or `..`, which is never opened. */
static inline bool hosting_dot_part(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == ((len == 1 && s[0] == 46) || (len == 2 && s[0] == 46 && s[1] == 46)))
{
  if (len == 1U) return s[0] == 46U;
  if (len == 2U) return s[0] == 46U && s[1] == 46U;
  return false;
}

/* Where the extension of a file path starts (after its dot), or 0: the last `.` or `/` must be a dot that is not
 * the first byte of the file name. */
static inline size_t hosting_ext_at(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return <= len)
  _ensures(return != 0 ==> (return >= 2 && s[return - 1] == 46 && s[return - 2] != 47 &&
                            _forall(size_t k, (return <= k && k < len) ==> !FEMU_HD_SEP(s[k]))))
  _ensures(return == 0 ==> FEMU_HD_EXT_NONE(s))
{
  size_t p = len;
  bool found = false;
  while (p > 0U && !found)
    _invariant(s._length == len && p <= len)
    _invariant(FEMU_HD_NO_SEP_FROM(s, p))
    _invariant(found ==> (p > 0 && FEMU_HD_SEP(s[p - 1])))
    _decreases(p + (found ? 0 : 1))
  {
    uint8_t c = s[p - 1U];
    if (c == 46U || c == 47U) {
      found = true;
    } else {
      _ghost_stmt(FemuHostingDecide.no_sep_step (reveal val_s) (SizeT.v $(p)));
      p = p - 1U;
    }
  }
  if (p == 0U || s[p - 1U] != 46U || p == 1U || s[p - 2U] == 47U) {
    _ghost_stmt(FemuHostingDecide.ext_none_intro (reveal val_s) (SizeT.v $(p)));
    return 0U;
  }
  return p;
}

/* The middle of a binary search range [lo, hi). */
static inline size_t hosting_mid(size_t lo, size_t hi)
  _requires(lo < hi)
  _ensures(lo <= return && return < hi && return == lo + (hi - lo) / 2)
{
  return lo + (hi - lo) / 2U;
}

/* A percent escape `%XY` of a path (`two`: both bytes after `%` are there): 1 it decodes to `*byte`, 0 it stays as
 * written (a decoded reserved byte), 2 refuse the path (not hex digits, or NUL). */
static inline uint8_t hosting_pct_decode(bool two, uint8_t hi, uint8_t lo, _out uint8_t *byte)
  _ensures(!(two && FEMU_HD_HEX(hi) && FEMU_HD_HEX(lo)) ==> (return == 2 && *byte == 0))
  _ensures((two && FEMU_HD_HEX(hi) && FEMU_HD_HEX(lo)) ==>
           (*byte == FEMU_HD_HEXV(hi) * 16 + FEMU_HD_HEXV(lo) &&
            return == (*byte == 0 ? 2 : FEMU_HD_RESERVED(*byte) ? 0 : 1)))
{
  *byte = 0U;
  if (!two || !FEMU_HD_HEX(hi) || !FEMU_HD_HEX(lo)) return 2U;
  uint8_t v = (uint8_t)(FEMU_HD_HEXV(hi) * 16U + FEMU_HD_HEXV(lo));
  *byte = v;
  if (v == 0U) return 2U;
  if (FEMU_HD_RESERVED(v)) return 0U;
  return 1U;
}

/* A rule is applied when it has a pattern and, when a destination is wanted, a destination. */
static inline bool hosting_rule_ready(bool pattern, bool want_dest, bool has_dest)
  _ensures(return == (pattern && (!want_dest || has_dest)))
{
  return pattern && (!want_dest || has_dest);
}

/* The digest bytes an entity tag shows: SHA-256 (32) in production, MD5 (16) otherwise. */
static inline uint32_t hosting_tag_bytes(bool production)
  _ensures(return == (production ? 32 : 16))
{
  if (production) return 32U;
  return 16U;
}

/* Compressed output is used only when deflate finished and the result is smaller. */
static inline bool hosting_gzip_smaller(bool finished, uint64_t out, uint64_t len)
  _ensures(return == (finished && out < len))
{
  return finished && out < len;
}

/* The headers of a generated page: 0 a plain message (emulator profile), 1 tagged and dated (strict), 3 also cached
 * for an hour (production exact). */
static inline uint8_t hosting_generated_policy(bool strict, bool production_exact)
  _ensures(return == (!strict ? 0 : production_exact ? 3 : 1))
{
  if (!strict) return 0U;
  if (production_exact) return 3U;
  return 1U;
}

/* The first index in [lo, hi) that is not white space (C isspace), or `hi`. */
static inline size_t hosting_skip_space(_array const uint8_t *s, size_t lo, size_t hi)
  _requires(lo <= hi && hi <= s._length)
  _ensures(lo <= return && return <= hi)
  _ensures(return < hi ==> !FEMU_HD_SPACE(s[return]))
  _ensures(_forall(size_t k, (lo <= k && k < return) ==> FEMU_HD_SPACE(s[k])))
{
  size_t at = lo;
  while (at < hi)
    _invariant(lo <= at && at <= hi && hi <= s._length)
    _invariant(_forall(size_t k, (lo <= k && k < at) ==> FEMU_HD_SPACE(s[k])))
    _decreases(hi - at)
  {
    if (!FEMU_HD_SPACE(s[at])) return at;
    at = at + 1U;
  }
  return hi;
}

#endif
