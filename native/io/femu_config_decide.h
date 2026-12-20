#ifndef FEMU_CONFIG_DECIDE_H
#define FEMU_CONFIG_DECIDE_H
/* Decisions of the configuration readers over scalars and bytes, proved with C-with-PAL (scripts/verify-pal.sh).
 * femu_config.c keeps the JSON walking, the arena copies and the messages; these choose which message, if any. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FemuConfigDecide,
  (* The number of bytes of s before hi that start a UTF-8 character (anything but 10xxxxxx). *)
  let rec leads (s: Seq.seq FStar.UInt8.t) (hi: nat) : Tot nat (decreases hi) =
    if hi = 0 || hi > Seq.length s then 0
    else leads s (hi - 1) + (let b = FStar.UInt8.v (Seq.index s (hi - 1)) in if b >= 128 && b <= 191 then 0 else 1)
  let leads_step (s: Seq.seq FStar.UInt8.t) (k: nat)
    : Lemma (requires k < Seq.length s)
            (ensures leads s (k + 1) == leads s k +
                     (let b = FStar.UInt8.v (Seq.index s k) in if b >= 128 && b <= 191 then 0 else 1)) = ()
  (* No C1 control character among the first n bytes: no 0xC2 followed by a byte up to 0x9F. *)
  let c1_free (s: Seq.seq FStar.UInt8.t) (n: nat) : prop =
    forall (k: nat). (0 < k /\ k < n /\ k < Seq.length s) ==>
      ~(FStar.UInt8.v (Seq.index s (k - 1)) == 194 /\ FStar.UInt8.v (Seq.index s k) <= 159)
  let c1_step (s: Seq.seq FStar.UInt8.t) (j: nat)
    : Lemma (requires c1_free s j /\ j < Seq.length s
                      /\ ~(j > 0 /\ FStar.UInt8.v (Seq.index s (j - 1)) == 194 /\ FStar.UInt8.v (Seq.index s j) <= 159))
            (ensures c1_free s (j + 1)) = ()
  let c1_stop (s: Seq.seq FStar.UInt8.t) (j: nat) (n: nat)
    : Lemma (requires 0 < j /\ j < n /\ j < Seq.length s
                      /\ FStar.UInt8.v (Seq.index s (j - 1)) == 194 /\ FStar.UInt8.v (Seq.index s j) <= 159)
            (ensures ~(c1_free s n)) = ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define FEMU_CONFIG_LEADS(s, hi) ((_specint)_inline_pulse(FemuConfigDecide.leads (reveal val_##s) $((_specint)(hi))))
#define FEMU_CONFIG_C1_FREE(s, n) ((_Bool)_inline_pulse(FemuConfigDecide.c1_free (reveal val_##s) (SizeT.v $(n))))
#define FEMU_CONFIG_DEC(c) ((c) >= 48 && (c) <= 57)
#define FEMU_CONFIG_LOWER_HEX(c) (FEMU_CONFIG_DEC(c) || ((c) >= 97 && (c) <= 102))
/* An OAuth scope byte of the reference's valid_scopes: letters, digits and `._:/-`. */
#define FEMU_CONFIG_SCOPE_BYTE(c) (((c) >= 97 && (c) <= 122) || ((c) >= 65 && (c) <= 90) || FEMU_CONFIG_DEC(c) || \
  (c) == 46 || (c) == 95 || (c) == 58 || (c) == 47 || (c) == 45)
/* A byte of a TOML bare key, and of an Auth API key once `.` is added. */
#define FEMU_CONFIG_BARE_BYTE(c) (FEMU_CONFIG_ALNUM(c) || (c) == 95 || (c) == 45)
#define FEMU_CONFIG_ALNUM(c) (((c) >= 97 && (c) <= 122) || ((c) >= 65 && (c) <= 90) || FEMU_CONFIG_DEC(c))
/* A byte of an Auth project ID in the number mapping: lowercase letters, digits and `-`. */
#define FEMU_CONFIG_PROJECT_BYTE(c) (((c) >= 97 && (c) <= 122) || FEMU_CONFIG_DEC(c) || (c) == 45)
/* A remote config user byte that is not an ASCII control character. */
#define FEMU_CONFIG_USER_BYTE(c) ((c) >= 32 && (c) != 127)
/* Byte `j` of a catalog date `YYYY-MM-DD` starting at `at`. */
#define FEMU_CONFIG_DATE_BYTE(s, at, j) (((j) == 4 || (j) == 7) ? (s)[(at) + (j)] == 45 : FEMU_CONFIG_DEC((s)[(at) + (j)]))

/* Whether two texts hold the same bytes: keyword and key matching of the readers. */
static inline bool femu_config_same(_array const uint8_t *a, size_t a_len, _array const uint8_t *b, size_t b_len)
  _requires(a._length == a_len && b._length == b_len)
  _ensures(return == (a_len == b_len && _forall(size_t j, j < a_len ==> a[j] == b[j])))
{
  if (a_len != b_len) return false;
  size_t j = 0U;
  while (j < a_len)
    _invariant(a._length == a_len && b._length == b_len && a_len == b_len && j <= a_len)
    _invariant(_forall(size_t k, k < j ==> a[k] == b[k]))
    _decreases(a_len - j)
  {
    if (a[j] != b[j]) return false;
    j = j + 1U;
  }
  return true;
}

/* Whether the text holds no NUL byte. */
static inline bool femu_config_no_nul(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == _forall(size_t j, j < len ==> s[j] != 0))
{
  size_t j = 0U;
  while (j < len)
    _invariant(s._length == len && j <= len)
    _invariant(_forall(size_t k, k < j ==> s[k] != 0))
    _decreases(len - j)
  {
    if (s[j] == 0U) return false;
    j = j + 1U;
  }
  return true;
}

/* Whether `lo <= v <= hi`: the range checks of integer settings. */
static inline bool femu_config_i64_within(int64_t v, int64_t lo, int64_t hi)
  _ensures(return == (lo <= v && v <= hi))
{
  return lo <= v && v <= hi;
}

/* Whether `lo <= v <= hi` for unsigned settings and counts. */
static inline bool femu_config_u64_within(uint64_t v, uint64_t lo, uint64_t hi)
  _ensures(return == (lo <= v && v <= hi))
{
  return lo <= v && v <= hi;
}

/* The phrase a JSON kind is named by in messages: 0 null, 1 a boolean, 2 an integer, 3 a number, 4 a string,
 * 5 an array, 6 an object. Kinds follow femu_json_kind_t (UINT64 is 7, an integer). */
static inline uint8_t femu_config_kind_phrase(uint32_t kind)
  _ensures(return <= 6)
  _ensures((kind <= 6 && kind != 2) ==> return == kind)
  _ensures((kind == 2 || kind == 7) ==> return == 2)
  _ensures(kind > 7 ==> return == 6)
{
  if (kind == 7U) return 2U;
  if (kind > 6U) return 6U;
  return (uint8_t)kind;
}

/* remoteConfig.updateUser text: 1 to 2048 bytes, at most 512 characters, no ASCII control character and no C1
 * control character (U+0080 to U+009F, bytes 0xC2 0x80 to 0xC2 0x9F). */
static inline bool femu_config_user_text_ok(_array const uint8_t *text, size_t len)
  _requires(text._length == len)
  _ensures(return == (len >= 1 && len <= 2048 &&
                      _forall(size_t j, j < len ==> FEMU_CONFIG_USER_BYTE(text[j])) &&
                      FEMU_CONFIG_C1_FREE(text, len) &&
                      FEMU_CONFIG_LEADS(text, len) <= 512))
{
  if (len == 0U || len > 2048U) return false;
  size_t count = 0U;
  size_t j = 0U;
  while (j < len)
    _invariant(text._length == len && j <= len && len <= 2048)
    _invariant(_forall(size_t k, k < j ==> FEMU_CONFIG_USER_BYTE(text[k])))
    _invariant(FEMU_CONFIG_C1_FREE(text, j))
    _invariant((_specint)count == FEMU_CONFIG_LEADS(text, j) && count <= j)
    _decreases(len - j)
  {
    uint8_t b = text[j];
    if (b < 32U || b == 127U) return false;
    if (j > 0U && text[j - 1U] == 194U && b <= 159U) {
      _ghost_stmt(FemuConfigDecide.c1_stop (reveal val_text) (SizeT.v $(j)) (SizeT.v $(len)));
      return false;
    }
    _ghost_stmt(FemuConfigDecide.c1_step (reveal val_text) (SizeT.v $(j)));
    _ghost_stmt(FemuConfigDecide.leads_step (reveal val_text) (SizeT.v $(j)));
    if (b < 128U || b > 191U) count = count + 1U;
    j = j + 1U;
  }
  return count <= 512U;
}

/* A catalog identifier: `prefix` followed by a date `YYYY-MM-DD`. */
static inline bool femu_config_catalog_id(_array const uint8_t *value, size_t len, _array const uint8_t *prefix, size_t n)
  _requires(value._length == len && prefix._length == n && n <= 64)
  _ensures(return == (len == n + 10 && _forall(size_t j, j < n ==> value[j] == prefix[j]) &&
                      _forall(size_t j, j < 10 ==> FEMU_CONFIG_DATE_BYTE(value, n, j))))
{
  if (len != n + 10U) return false;
  size_t j = 0U;
  while (j < n)
    _invariant(value._length == len && prefix._length == n && len == n + 10 && j <= n)
    _invariant(_forall(size_t k, k < j ==> value[k] == prefix[k]))
    _decreases(n - j)
  {
    if (value[j] != prefix[j]) return false;
    j = j + 1U;
  }
  size_t i = 0U;
  while (i < 10U)
    _invariant(value._length == len && prefix._length == n && len == n + 10 && i <= 10)
    _invariant(_forall(size_t k, k < n ==> value[k] == prefix[k]))
    _invariant(_forall(size_t k, k < i ==> FEMU_CONFIG_DATE_BYTE(value, n, k)))
    _decreases(10 - i)
  {
    uint8_t b = value[n + i];
    if (i == 4U || i == 7U) {
      if (b != 45U) return false;
    } else if (b < 48U || b > 57U) {
      return false;
    }
    i = i + 1U;
  }
  return true;
}

/* One OAuth scope of an IdP signer: 1 to 128 bytes of FEMU_CONFIG_SCOPE_BYTE. */
static inline bool femu_config_scope_ok(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == (len >= 1 && len <= 128 && _forall(size_t j, j < len ==> FEMU_CONFIG_SCOPE_BYTE(s[j]))))
{
  if (len == 0U || len > 128U) return false;
  size_t j = 0U;
  while (j < len)
    _invariant(s._length == len && j <= len)
    _invariant(_forall(size_t k, k < j ==> FEMU_CONFIG_SCOPE_BYTE(s[k])))
    _decreases(len - j)
  {
    uint8_t ch = s[j];
    if (!FEMU_CONFIG_SCOPE_BYTE(ch)) return false;
    j = j + 1U;
  }
  return true;
}

/* An Auth project ID of the number mapping: at least one byte of FEMU_CONFIG_PROJECT_BYTE. */
static inline bool femu_config_auth_project_ok(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == (len >= 1 && _forall(size_t j, j < len ==> FEMU_CONFIG_PROJECT_BYTE(s[j]))))
{
  if (len == 0U) return false;
  size_t j = 0U;
  while (j < len)
    _invariant(s._length == len && j <= len)
    _invariant(_forall(size_t k, k < j ==> FEMU_CONFIG_PROJECT_BYTE(s[k])))
    _decreases(len - j)
  {
    uint8_t ch = s[j];
    if (!FEMU_CONFIG_PROJECT_BYTE(ch)) return false;
    j = j + 1U;
  }
  return true;
}

/* A positive decimal string of at most `max_len` digits without a leading zero. */
static inline bool femu_config_positive_decimal(_array const uint8_t *s, size_t len, size_t max_len)
  _requires(s._length == len)
  _ensures(return == (len >= 1 && len <= max_len && s[0] != 48 && _forall(size_t j, j < len ==> FEMU_CONFIG_DEC(s[j]))))
{
  if (len == 0U || len > max_len || s[0] == 48U) return false;
  size_t j = 0U;
  while (j < len)
    _invariant(s._length == len && j <= len)
    _invariant(_forall(size_t k, k < j ==> FEMU_CONFIG_DEC(s[k])))
    _decreases(len - j)
  {
    if (s[j] < 48U || s[j] > 57U) return false;
    j = j + 1U;
  }
  return true;
}

/* Lowercase hexadecimal text. */
static inline bool femu_config_lower_hex(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == _forall(size_t j, j < len ==> FEMU_CONFIG_LOWER_HEX(s[j])))
{
  size_t j = 0U;
  while (j < len)
    _invariant(s._length == len && j <= len)
    _invariant(_forall(size_t k, k < j ==> FEMU_CONFIG_LOWER_HEX(s[k])))
    _decreases(len - j)
  {
    uint8_t ch = s[j];
    if (!FEMU_CONFIG_LOWER_HEX(ch)) return false;
    j = j + 1U;
  }
  return true;
}

/* The value of one lowercase hexadecimal digit. */
static inline uint8_t femu_config_hex_value(uint8_t ch)
  _requires(FEMU_CONFIG_LOWER_HEX(ch))
  _ensures(return < 16)
  _ensures(FEMU_CONFIG_DEC(ch) ==> return == ch - 48)
  _ensures(ch >= 97 ==> return == ch - 87)
{
  if (ch >= 97U) return (uint8_t)(ch - 87U);
  return (uint8_t)(ch - 48U);
}

/* An RSA public key whose normalized components exceed rsa 0.9.10's limits (4096 and 33 bits). */
static inline bool femu_config_rsa_oversized(size_t n_len, size_t e_len, uint8_t e_first)
  _ensures(return == (n_len > 512 || e_len > 5 || (e_len == 5 && e_first > 1)))
{
  return n_len > 512U || e_len > 5U || (e_len == 5U && e_first > 1U);
}

/* A key that would be valid but for a modulus under 2048 bits: odd modulus, exponent at least 3. */
static inline bool femu_config_rsa_short(size_t n_len, uint8_t n_first, uint8_t n_last, size_t e_len, uint8_t e_first)
  _ensures(return == (n_len != 0 && n_last % 2 == 1 && e_len != 0 && (e_len > 1 || e_first >= 3) &&
                      (n_len < 256 || (n_len == 256 && n_first < 128))))
{
  return n_len != 0U && n_last % 2U == 1U && e_len != 0U && (e_len > 1U || e_first >= 3U) &&
         (n_len < 256U || (n_len == 256U && n_first < 128U));
}

/* The base64url text of an IdP key's modulus or exponent is longer than a 8192-bit modulus or a 33-bit exponent. */
static inline bool femu_config_idp_key_long(bool n_text, size_t n_len, bool e_text, size_t e_len)
  _ensures(return == ((n_text && n_len > 1366) || (e_text && e_len > 8)))
{
  return (n_text && n_len > 1366U) || (e_text && e_len > 8U);
}

/* TOML string style of a key, as toml_writer chooses it: bit 1 literal (single quotes), bit 2 multi-line.
 * `singles`/`doubles` are the longest runs of `'` and `"`. */
static inline uint8_t femu_config_toml_style(bool control, bool slash, bool newline, size_t singles, size_t doubles)
  _ensures(return <= 3)
  _ensures((return % 2 == 1) == (!control && (slash || doubles > 0 || newline) &&
                                 ((singles == 0 && !newline) || ((slash || doubles >= 3) && singles < 3))))
  _ensures((return >= 2) == (newline || (!control && (slash || doubles > 0) && !(singles == 0 && !newline) &&
                                         ((!slash && doubles < 3) || singles < 3))))
{
  bool quoted = !control && (slash || doubles > 0U || newline);
  bool bare = singles == 0U && !newline;
  bool literal = quoted && (bare || ((slash || doubles >= 3U) && singles < 3U));
  bool multi = newline || (quoted && !bare && ((!slash && doubles < 3U) || singles < 3U));
  if (literal) {
    if (multi) return 3U;
    return 1U;
  }
  if (multi) return 2U;
  return 0U;
}

/* How a basic TOML string writes byte `c` after a run of `run` double quotes (`run` counts this byte if it is one):
 * 0 as itself, 1 after a backslash, 2 `\b`, 3 `\t`, 4 `\f`, 5 `\r`, 6 as `\uXXXX`. `\n` stays itself (it only occurs
 * in multi-line strings). */
static inline uint8_t femu_config_toml_escape(uint8_t c, bool multi, size_t run)
  _ensures(return <= 6)
  _ensures(c == 10 ==> return == 0)
  _ensures((c != 10 && (c == 92 || run > (multi ? 2 : 0))) ==> return == 1)
  _ensures((c != 10 && c != 92 && run <= (multi ? 2 : 0)) ==>
           return == (c == 8 ? 2 : c == 9 ? 3 : c == 12 ? 4 : c == 13 ? 5 : (c < 32 || c == 127) ? 6 : 0))
{
  if (c == 10U) return 0U;
  if (c == 92U || run > (multi ? 2U : 0U)) return 1U;
  if (c == 8U) return 2U;
  if (c == 9U) return 3U;
  if (c == 12U) return 4U;
  if (c == 13U) return 5U;
  if (c < 32U || c == 127U) return 6U;
  return 0U;
}

/* A text the reader only copies: 0 usable, 1 empty, 2 at least `cap` bytes (no room for the NUL), 3 a byte below
 * 0x20 or 0x7F when `control` is set, or a NUL byte when it is not. */
static inline uint8_t femu_config_text_issue(_array const uint8_t *s, size_t len, size_t cap, bool control)
  _requires(s._length == len)
  _ensures(return <= 3)
  _ensures((return == 1) == (len == 0))
  _ensures((return == 2) == (len > 0 && len >= cap))
  _ensures((return == 3) == (len > 0 && len < cap &&
                             _exists(size_t j, j < len && (control ? (s[j] < 32 || s[j] == 127) : s[j] == 0))))
{
  if (len == 0U) return 1U;
  if (len >= cap) return 2U;
  size_t j = 0U;
  while (j < len)
    _invariant(s._length == len && j <= len && len < cap)
    _invariant(_forall(size_t k, k < j ==> !(control ? (s[k] < 32 || s[k] == 127) : s[k] == 0)))
    _decreases(len - j)
  {
    uint8_t b = s[j];
    if (control ? (b < 32U || b == 127U) : b == 0U) return 3U;
    j = j + 1U;
  }
  return 0U;
}

/* How the debug quoting writes byte `ch`: 0 itself, 1 `\"`, 2 `\\`, 3 `\0`, 4 `\t`, 5 `\n`, 6 `\r`, 7 `\u{..}`. */
static inline uint8_t femu_config_quote_escape(uint8_t ch)
  _ensures(return <= 7)
  _ensures(return == (ch == 34 ? 1 : ch == 92 ? 2 : ch == 0 ? 3 : ch == 9 ? 4 : ch == 10 ? 5 : ch == 13 ? 6 :
                      (ch < 32 || ch == 127) ? 7 : 0))
{
  if (ch == 34U) return 1U;
  if (ch == 92U) return 2U;
  if (ch == 0U) return 3U;
  if (ch == 9U) return 4U;
  if (ch == 10U) return 5U;
  if (ch == 13U) return 6U;
  if (ch < 32U || ch == 127U) return 7U;
  return 0U;
}

/* Whether `k` more bytes still leave room for the closing quote and NUL in `cap` after `n` written. */
static inline bool femu_config_quote_room(size_t n, size_t k, size_t cap)
  _requires(n <= cap && k <= 16)
  _ensures(return == ((_specint)n + (_specint)k + 2 <= (_specint)cap))
{
  return k + 2U <= cap - n;
}

/* A two-way setting whose second value needs the strict profile: 0 accepted, 1 neither value (`mode` 2),
 * 2 the second value (`mode` 1) outside the strict profile. */
static inline uint8_t femu_config_mode_refusal(uint32_t mode, bool strict)
  _ensures(return <= 2)
  _ensures((return == 1) == (mode >= 2))
  _ensures((return == 2) == (mode == 1 && !strict))
{
  if (mode >= 2U) return 1U;
  if (mode == 1U && !strict) return 2U;
  return 0U;
}

/* auth.idpAssertions (mode 0 fixture, 1 signed, 2 other) against the profile and the configured signers:
 * 0 accepted, 1 neither value, 2 signed outside the strict profile, 3 fixture although strict signers exist. */
static inline uint8_t femu_config_idp_assertions_refusal(uint32_t mode, bool strict, bool has_signers)
  _ensures(return <= 3)
  _ensures((return == 1) == (mode >= 2))
  _ensures((return == 2) == (mode == 1 && !strict))
  _ensures((return == 3) == (mode == 0 && strict && has_signers))
{
  if (mode >= 2U) return 1U;
  if (mode == 1U && !strict) return 2U;
  if (mode == 0U && strict && has_signers) return 3U;
  return 0U;
}

/* An Auth API key: at least one byte of letters, digits and `._-`. */
static inline bool femu_config_api_key_ok(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == (len >= 1 && _forall(size_t j, j < len ==> (FEMU_CONFIG_BARE_BYTE(s[j]) || s[j] == 46))))
{
  if (len == 0U) return false;
  size_t j = 0U;
  while (j < len)
    _invariant(s._length == len && j <= len)
    _invariant(_forall(size_t k, k < j ==> (FEMU_CONFIG_BARE_BYTE(s[k]) || s[k] == 46)))
    _decreases(len - j)
  {
    uint8_t ch = s[j];
    if (!FEMU_CONFIG_BARE_BYTE(ch) && ch != 46U) return false;
    j = j + 1U;
  }
  return true;
}

/* A TOML key that can be written bare: at least one byte of letters, digits, `_` and `-`. */
static inline bool femu_config_bare_key(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == (len >= 1 && _forall(size_t j, j < len ==> FEMU_CONFIG_BARE_BYTE(s[j]))))
{
  if (len == 0U) return false;
  size_t j = 0U;
  while (j < len)
    _invariant(s._length == len && j <= len)
    _invariant(_forall(size_t k, k < j ==> FEMU_CONFIG_BARE_BYTE(s[k])))
    _decreases(len - j)
  {
    uint8_t ch = s[j];
    if (!FEMU_CONFIG_BARE_BYTE(ch)) return false;
    j = j + 1U;
  }
  return true;
}

/* The buffer for a file of `size` bytes read up to `limit`: one byte more than it can hold, to see growth. */
static inline size_t femu_config_read_cap(int64_t size, size_t limit)
  _requires(limit < 1073741824)
  _ensures(return == ((size >= 0 && (_specint)size < (_specint)limit) ? (_specint)size + 1 : (_specint)limit + 1))
{
  if (size >= 0 && size < (int64_t)limit) return (size_t)size + 1U;
  return limit + 1U;
}

/* The outcome of reading a file into a buffer of `cap` bytes: 0 read, 1 no buffer, 2 read error, 3 more than
 * `limit` bytes, 4 the file filled the buffer (it grew since its size was taken). */
static inline uint8_t femu_config_read_issue(bool have_buf, bool failed, size_t n, size_t cap, size_t limit)
  _ensures(return <= 4)
  _ensures((return == 1) == !have_buf)
  _ensures((return == 2) == (have_buf && failed))
  _ensures((return == 3) == (have_buf && !failed && n > limit))
  _ensures((return == 4) == (have_buf && !failed && n <= limit && n == cap))
{
  if (!have_buf) return 1U;
  if (failed) return 2U;
  if (n > limit) return 3U;
  if (n == cap) return 4U;
  return 0U;
}

/* A loopback `bind`: exactly `127.0.0.1`, `localhost`, `::1` or `[::1]`. */
static inline bool femu_config_loopback_bind(_array const uint8_t *s, size_t len)
  _requires(s._length == len)
  _ensures(return == ((len == 9 && s[0] == 49 && s[1] == 50 && s[2] == 55 && s[3] == 46 && s[4] == 48 && s[5] == 46 &&
                       s[6] == 48 && s[7] == 46 && s[8] == 49) ||
                      (len == 9 && s[0] == 108 && s[1] == 111 && s[2] == 99 && s[3] == 97 && s[4] == 108 &&
                       s[5] == 104 && s[6] == 111 && s[7] == 115 && s[8] == 116) ||
                      (len == 3 && s[0] == 58 && s[1] == 58 && s[2] == 49) ||
                      (len == 5 && s[0] == 91 && s[1] == 58 && s[2] == 58 && s[3] == 49 && s[4] == 93)))
{
  if (len == 9U) {
    if (s[0] == 49U && s[1] == 50U && s[2] == 55U && s[3] == 46U && s[4] == 48U && s[5] == 46U && s[6] == 48U &&
        s[7] == 46U && s[8] == 49U) return true;
    return s[0] == 108U && s[1] == 111U && s[2] == 99U && s[3] == 97U && s[4] == 108U && s[5] == 104U &&
           s[6] == 111U && s[7] == 115U && s[8] == 116U;
  }
  if (len == 3U) return s[0] == 58U && s[1] == 58U && s[2] == 49U;
  if (len == 5U) return s[0] == 91U && s[1] == 58U && s[2] == 58U && s[3] == 49U && s[4] == 93U;
  return false;
}

/* An explicit firestore.edition against limits.queryCatalog: 0 consistent, 1 standard with a null query catalog,
 * 2 enterprise with a Standard (string) query catalog. */
static inline uint8_t femu_config_edition_query_refusal(bool enterprise, bool has_query, bool query_null, bool query_text)
  _ensures(return <= 2)
  _ensures((return == 1) == (!enterprise && has_query && query_null))
  _ensures((return == 2) == (enterprise && has_query && query_text))
{
  if (!enterprise && has_query && query_null) return 1U;
  if (enterprise && has_query && query_text) return 2U;
  return 0U;
}

/* One item of a list of names: 0 accepted, 1 not a string, otherwise 1 + the name check's issue (1 not a name,
 * 2 an IP address for host entries). */
static inline uint8_t femu_config_item_refusal(bool is_string, uint32_t issue)
  _requires(issue <= 2)
  _ensures(return <= 3)
  _ensures(return == (!is_string ? 1 : issue == 0 ? 0 : issue + 1))
{
  if (!is_string) return 1U;
  if (issue == 0U) return 0U;
  if (issue == 1U) return 2U;
  return 3U;
}

#endif
