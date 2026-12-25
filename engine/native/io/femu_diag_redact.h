#ifndef FEMU_DIAG_REDACT_H
#define FEMU_DIAG_REDACT_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_ascii.h"

/* What a diagnostic bundle may show of a text, proved with PAL.
 *
 * A text is shown up to the first secret in it and no further: everything from there on becomes one "[REDACTED]". The
 * rest is dropped rather than resumed after the value, because where a secret ends is a guess (a password can hold any
 * byte) and a wrong guess would publish it. A position holds a secret when
 *
 *   - the word `bearer` starts there, in any case;
 *   - the word `basic` starts there, in any case, and what follows its blanks is no ordinary word ("basic auth" is shown);
 *   - the `://` of a URL that names a user starts there: an `@` follows before the `/`, `?`, `#`, `"` or white space that
 *     ends the authority. An `@` in a path is shown. A `'` ends nothing, because a password in a URL may hold one;
 *   - a name of the table starts there, in any case ("password\0", "token\1\0": see FEMU_DIAG_NAMES); or
 *   - a long run of the bytes that opaque credentials are made of starts there. */

#define FEMU_DIAG_RUN 40U       /* letters, digits, `-` and `_`: a hexadecimal token, a base64url one; a UUID has 36 */
#define FEMU_DIAG_WIDE_RUN 64U  /* letters, digits, `+`, `/` and `=`: a line of a PEM body. A path in a stack trace seldom has
                                * as many without a `.`, `-` or `_`. */

/* The names, each closed by a 0. A 1 before the 0 asks for a separator after the name (`:`, `=` or `%`, with blanks,
 * quotes and backslashes before it), for words that ordinary messages also use: "Unexpected token }" is shown. */
#define FEMU_DIAG_NAMES                                                                                               \
  "password\0" "passwd\0" "passphrase\0" "pass\1\0" "pwd\1\0"                                                         \
  "controltoken\0" "control_token\0" "control-token\0" "owner-token\0"                                                \
  "idtoken\0" "id_token\0" "id-token\0" "refreshtoken\0" "refresh_token\0" "refresh-token\0"                          \
  "accesstoken\0" "access_token\0" "access-token\0" "customtoken\0" "custom_token\0" "custom-token\0"                 \
  "appchecktoken\0" "app_check_token\0" "x-firebase-appcheck\0" "debugtoken\0" "debug_token\0"                        \
  "oobcode\0" "oob_code\0" "ooblink\0" "sessioninfo\0" "session_info\0" "sessioncookie\0" "session_cookie\0"          \
  "verificationcode\0" "verification_code\0" "smscode\0" "sms_code\0" "pendingcredential\0"                           \
  "apikey\0" "api_key\0" "api-key\0" "api key\0" "_key\1\0" "?key\1\0" "&key\1\0" "?code\1\0" "&code\1\0" "?auth\1\0" "&auth\1\0" \
  "privatekey\0" "private_key\0" "private-key\0" "private key\0" "signerkey\0" "signer_key\0"                         \
  "clientsecret\0" "client_secret\0" "client-secret\0" "sharedsecret\0" "secretkey\0" "secret_key\0"                  \
  "secretaccesskey\0" "otpauth:\0"                                                                                    \
  "token\1\0" "secret\1\0" "authorization\1\0" "cookie\1\0" "credential\1\0" "credentials\1\0" "jwt\1\0"              \
  "signature\1\0" "eyj\0" "aiza\0" "ya29.\0" "gocspx-\0" "-----begin\0" "ghp_\0" "github_pat_\0" "sk_live_\0"         \
  "sk_test_\0" "whsec_\0"

_include_pulse(FemuDiagRedact,
  (* The C preprocessor reads this module first: `bool`, `true`, `false` and `assert` are macros there, so none is written. *)
  let at (s: Seq.seq FStar.UInt8.t) (i: nat) : int = if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0 - 1

  let lower (c: int) : int = if c >= 65 && c <= 90 then c + 32 else c

  (* The bytes of opaque credentials: of base64url, or of ordinary base64 when wide. *)
  let dense (c: int) wide =
    (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)
    || (if wide then c = 43 || c = 47 || c = 61 else c = 45 || c = 95)

  (* The left bytes from i on are all opaque and inside the text. *)
  let rec runs (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) (left: nat) wide : Tot _ (decreases left) =
    left = 0 || (i < len && dense (at s i) wide && runs s len (i + 1) (left - 1) wide)

  let separator (c: int) = c = 58 || c = 61 || c = 37
  let filler (c: int) = c = 32 || c = 9 || c = 34 || c = 39 || c = 92

  (* A separator follows from i on, after fillers alone. A text that is a key is itself followed by its value. *)
  let rec separated (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) key
    : Tot _ (decreases (if i >= len then 0 else len - i)) =
    if i >= len then key else separator (at s i) || (filler (at s i) && separated s len (i + 1) key)

  (* The name of the table t from a on starts at i. A name the table does not close names nothing. *)
  let rec named (t: Seq.seq FStar.UInt8.t) (n: nat) (a: nat) (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) key
    : Tot _ (decreases (if a >= n then 0 else n - a)) =
    a < n && (at t a = 0
              || (if at t a = 1 then separated s len i key
                  else i < len && lower (at s i) = at t a && named t n (a + 1) s len (i + 1) key))

  let rec zero (t: Seq.seq FStar.UInt8.t) (a: nat) (n: nat) : Tot nat (decreases (if a >= n then 0 else n - a)) =
    if a >= n then n else if at t a = 0 then a else zero t (a + 1) n

  let rec zero_ge (t: Seq.seq FStar.UInt8.t) (a: nat) (n: nat)
    : Lemma (requires a <= n) (ensures zero t a n >= a /\ zero t a n <= n) (decreases (n - a)) =
    if a < n && at t a <> 0 then zero_ge t (a + 1) n

  (* Some name of the table from a on starts at i. *)
  let rec listed (t: Seq.seq FStar.UInt8.t) (n: nat) (a: nat) (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) key
    : Tot _ (decreases (if a >= n then 0 else n - a)) =
    a < n && (zero_ge t a n; named t n a s len i key || listed t n (zero t a n + 1) s len i key)

  let bearer (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) =
    i + 6 <= len && lower (at s i) = 98 && lower (at s (i + 1)) = 101 && lower (at s (i + 2)) = 97
    && lower (at s (i + 3)) = 114 && lower (at s (i + 4)) = 101 && lower (at s (i + 5)) = 114

  (* The bytes that no ordinary word has after its first: capitals, digits and the signs of base64. *)
  let coding (c: int) = (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c = 43 || c = 47 || c = 61

  (* A coding byte follows from i on, after small letters, hyphens and underscores alone. *)
  let rec coded (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat)
    : Tot _ (decreases (if i >= len then 0 else len - i)) =
    i < len && (coding (at s i)
                || (((at s i >= 97 && at s i <= 122) || at s i = 45 || at s i = 95) && coded s len (i + 1)))

  (* After blanks alone, a word starts that is coded past its first byte. *)
  let rec passed (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat)
    : Tot _ (decreases (if i >= len then 0 else len - i)) =
    i < len && (if at s i = 32 || at s i = 9 then passed s len (i + 1)
                else (dense (at s i) (1 = 0) || dense (at s i) (1 = 1)) && coded s len (i + 1))

  let basic (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) =
    i + 6 <= len && lower (at s i) = 98 && lower (at s (i + 1)) = 97 && lower (at s (i + 2)) = 115
    && lower (at s (i + 3)) = 105 && lower (at s (i + 4)) = 99 && (at s (i + 5) = 32 || at s (i + 5) = 9)
    && passed s len (i + 6)

  (* What ends the authority of a URL: a slash, a question mark, a number sign, a double quote or white space. *)
  let closing (c: int) = c = 47 || c = 63 || c = 35 || c = 34 || c = 32 || (c >= 9 && c <= 13)

  (* An at sign follows from i on before the authority ends. *)
  let rec user (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat)
    : Tot _ (decreases (if i >= len then 0 else len - i)) =
    i < len && (at s i = 64 || (not (closing (at s i)) && user s len (i + 1)))

  (* A colon and two slashes start at i, and the authority after them names a user. *)
  let url (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) =
    i + 3 <= len && at s i = 58 && at s (i + 1) = 47 && at s (i + 2) = 47 && user s len (i + 3)

  let dashes (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) =
    i + 5 <= len && at s i = 45 && at s (i + 1) = 45 && at s (i + 2) = 45 && at s (i + 3) = 45 && at s (i + 4) = 45

  (* The marker of a PEM block at i, in any case: 2 opens one, 1 closes one, 0 is none. *)
  let marker (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) : nat =
    if not (dashes s len i) then 0
    else if i + 10 <= len && lower (at s (i + 5)) = 98 && lower (at s (i + 6)) = 101 && lower (at s (i + 7)) = 103
            && lower (at s (i + 8)) = 105 && lower (at s (i + 9)) = 110 then 2
    else if i + 8 <= len && lower (at s (i + 5)) = 101 && lower (at s (i + 6)) = 110 && lower (at s (i + 7)) = 100 then 1
    else 0

  (* The last marker from i on, or the one seen before when there is none. *)
  let rec markers (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) (seen: nat)
    : Tot nat (decreases (if i >= len then 0 else len - i)) =
    if i >= len then seen else markers s len (i + 1) (if marker s len i = 0 then seen else marker s len i)

  let secret (t: Seq.seq FStar.UInt8.t) (n: nat) (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) key =
    bearer s len i || basic s len i || url s len i || listed t n 0 s len i key || runs s len i 40 (1 = 0) || runs s len i 64 (1 = 1)

  (* The first position from i on that holds a secret, or len. *)
  let rec cut (t: Seq.seq FStar.UInt8.t) (n: nat) (s: Seq.seq FStar.UInt8.t) (len: nat) (i: nat) key
    : Tot nat (decreases (if i >= len then 0 else len - i)) =
    if i >= len then len else if secret t n s len i key then i else cut t n s len (i + 1) key

  let zero_is (t: Seq.seq FStar.UInt8.t) (a: FStar.SizeT.t) (n: FStar.SizeT.t) (e: FStar.SizeT.t)
    : Lemma (requires FStar.SizeT.v a <= FStar.SizeT.v e /\ FStar.SizeT.v e <= FStar.SizeT.v n
                      /\ FStar.SizeT.v n <= Seq.length t
                      /\ (forall (j: FStar.SizeT.t). FStar.SizeT.v a <= FStar.SizeT.v j /\ FStar.SizeT.v j < FStar.SizeT.v e ==>
                        FStar.UInt8.v (Seq.index t (FStar.SizeT.v j)) <> 0)
                      /\ (FStar.SizeT.v e < FStar.SizeT.v n ==> FStar.UInt8.v (Seq.index t (FStar.SizeT.v e)) = 0))
            (ensures zero t (FStar.SizeT.v a) (FStar.SizeT.v n) == FStar.SizeT.v e) =
    let rec go (i: nat { FStar.SizeT.v a <= i /\ i <= FStar.SizeT.v e })
      : Lemma (ensures zero t i (FStar.SizeT.v n) == FStar.SizeT.v e) (decreases (FStar.SizeT.v e - i)) =
      if i < FStar.SizeT.v e then
        (FStar.SizeT.fits_lte i (FStar.SizeT.v n);
         let _ : squash (FStar.UInt8.v (Seq.index t (FStar.SizeT.v (FStar.SizeT.uint_to_t i))) <> 0) = () in
         go (i + 1))
    in go (FStar.SizeT.v a)
)

#define FEMU_DIAG_OPAQUE(c, wide)                                                              \
  (((c) >= 48 && (c) <= 57) || ((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || \
   ((wide) ? ((c) == 43 || (c) == 47 || (c) == 61) : ((c) == 45 || (c) == 95)))
#define FEMU_DIAG_RUNS(s, len, i, left, wide)                                                                 \
  ((_Bool)_inline_pulse(FemuDiagRedact.runs (reveal val_##s) (SizeT.v $(len)) (SizeT.v $(i)) $((_specint)(left)) $(wide)))
#define FEMU_DIAG_SEPARATED(s, len, i, key) \
  ((_Bool)_inline_pulse(FemuDiagRedact.separated (reveal val_##s) (SizeT.v $(len)) (SizeT.v $(i)) $(key)))
#define FEMU_DIAG_NAMED(t, n, a, s, len, i, key)                                                              \
  ((_Bool)_inline_pulse(FemuDiagRedact.named (reveal val_##t) (SizeT.v $(n)) (SizeT.v $(a)) (reveal val_##s) \
                          (SizeT.v $(len)) (SizeT.v $(i)) $(key)))
#define FEMU_DIAG_LISTED(t, n, a, s, len, i, key)                                                              \
  ((_Bool)_inline_pulse(FemuDiagRedact.listed (reveal val_##t) (SizeT.v $(n)) $((_specint)(a)) (reveal val_##s) \
                          (SizeT.v $(len)) (SizeT.v $(i)) $(key)))
#define FEMU_DIAG_BEARER(s, len, i) \
  ((_Bool)_inline_pulse(FemuDiagRedact.bearer (reveal val_##s) (SizeT.v $(len)) (SizeT.v $(i))))
#define FEMU_DIAG_CODED(s, len, i) \
  ((_Bool)_inline_pulse(FemuDiagRedact.coded (reveal val_##s) (SizeT.v $(len)) (SizeT.v $(i))))
#define FEMU_DIAG_PASSED(s, len, i) \
  ((_Bool)_inline_pulse(FemuDiagRedact.passed (reveal val_##s) (SizeT.v $(len)) (SizeT.v $(i))))
#define FEMU_DIAG_BASIC(s, len, i) \
  ((_Bool)_inline_pulse(FemuDiagRedact.basic (reveal val_##s) (SizeT.v $(len)) (SizeT.v $(i))))
#define FEMU_DIAG_USER(s, len, i) \
  ((_Bool)_inline_pulse(FemuDiagRedact.user (reveal val_##s) (SizeT.v $(len)) (SizeT.v $(i))))
#define FEMU_DIAG_URL(s, len, i) \
  ((_Bool)_inline_pulse(FemuDiagRedact.url (reveal val_##s) (SizeT.v $(len)) (SizeT.v $(i))))
#define FEMU_DIAG_MARKER(s, len, i) \
  ((_specint)_inline_pulse(FemuDiagRedact.marker (reveal val_##s) (SizeT.v $(len)) (SizeT.v $(i))))
#define FEMU_DIAG_MARKERS(s, len, i, seen) \
  ((_specint)_inline_pulse(FemuDiagRedact.markers (reveal val_##s) (SizeT.v $(len)) $((_specint)(i)) (UInt32.v $(seen))))
#define FEMU_DIAG_SECRET(t, n, s, len, i, key)                                                              \
  ((_Bool)_inline_pulse(FemuDiagRedact.secret (reveal val_##t) (SizeT.v $(n)) (reveal val_##s) (SizeT.v $(len)) \
                          (SizeT.v $(i)) $(key)))
#define FEMU_DIAG_CUT(t, n, s, len, i, key)                                                              \
  ((_specint)_inline_pulse(FemuDiagRedact.cut (reveal val_##t) (SizeT.v $(n)) (reveal val_##s) (SizeT.v $(len)) \
                             $((_specint)(i)) $(key)))

static inline bool femu_diag_opaque(uint8_t c, bool wide)
  _ensures(return == FEMU_DIAG_OPAQUE(c, wide))
{
  if (c >= 48U && c <= 57U) return true;
  if (c >= 65U && c <= 90U) return true;
  if (c >= 97U && c <= 122U) return true;
  if (wide) return c == 43U || c == 47U || c == 61U;
  return c == 45U || c == 95U;
}

/* End of an unpadded base64url Firestore index definition. Resume redaction at the delimiter. */
static inline size_t femu_diag_index_end(_array const uint8_t *s, size_t len, size_t start)
  _requires(start <= len && len <= s._length)
  _ensures(start <= return && return <= len)
  _ensures(return < len ==> !FEMU_DIAG_OPAQUE(s[return], false))
  _ensures(_forall(size_t j, start <= j && j < return ==> FEMU_DIAG_OPAQUE(s[j], false)))
{
  size_t i = start;
  while (i < len)
    _invariant(start <= i && i <= len && len <= s._length)
    _invariant(_forall(size_t j, start <= j && j < i ==> FEMU_DIAG_OPAQUE(s[j], false)))
    _decreases(len - i)
  {
    if (!femu_diag_opaque(s[i], false)) return i;
    i = i + 1U;
  }
  return i;
}

/* The `need` bytes from `i` on are inside the text and could all belong to one opaque credential. */
static inline bool femu_diag_runs(_array const uint8_t *s, size_t len, size_t i, size_t need, bool wide)
  _requires(len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_RUNS(s, len, i, need, wide))
{
  size_t p = i, left = need;
  while (left > 0U)
    _invariant(p <= len && len <= s._length)
    _invariant(FEMU_DIAG_RUNS(s, len, p, left, wide) == FEMU_DIAG_RUNS(s, len, i, need, wide))
    _decreases(left)
  {
    if (p >= len) return false;
    if (!femu_diag_opaque(s[p], wide)) return false;
    p = p + 1U;
    left = left - 1U;
  }
  return true;
}

/* A separator follows from `i` on, after blanks, quotes and backslashes alone. */
static inline bool femu_diag_separated(_array const uint8_t *s, size_t len, size_t i, bool key)
  _requires(len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_SEPARATED(s, len, i, key))
{
  size_t p = i;
  while (p < len)
    _invariant(p <= len && len <= s._length)
    _invariant(FEMU_DIAG_SEPARATED(s, len, p, key) == FEMU_DIAG_SEPARATED(s, len, i, key))
    _decreases(len - p)
  {
    uint8_t c = s[p];
    if (c == 58U || c == 61U || c == 37U) return true;
    if (c != 32U && c != 9U && c != 34U && c != 39U && c != 92U) return false;
    p = p + 1U;
  }
  return key;
}

/* The text has the lowercase byte `want` of a name at `p`, in either case; 0 and 1 are the table's own marks. */
static inline bool femu_diag_letter(_array const uint8_t *s, size_t len, size_t p, uint8_t want)
  _requires(len <= s._length)
  _ensures(return == (want > 1 && p < len && FEMU_SVC_LOWER(s[p]) == want))
{
  if (want <= 1U) return false;
  if (p >= len) return false;
  return femu_svc_lower(s[p]) == want;
}

/* The name of the table from `a` on starts at `i`. */
static inline bool femu_diag_named(_array const uint8_t *t, size_t n, size_t a, _array const uint8_t *s, size_t len,
                                   size_t i, bool key)
  _requires(n <= t._length && a <= n && len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_NAMED(t, n, a, s, len, i, key))
{
  size_t q = a, p = i;
  while (q < n)
    _invariant(q <= n && n <= t._length && p <= len && len <= s._length)
    _invariant(FEMU_DIAG_NAMED(t, n, q, s, len, p, key) == FEMU_DIAG_NAMED(t, n, a, s, len, i, key))
    _decreases(n - q)
  {
    uint8_t want = t[q];
    if (want == 0U) return true;
    if (want == 1U) return femu_diag_separated(s, len, p, key);
    if (!femu_diag_letter(s, len, p, want)) return false;
    p = p + 1U;
    q = q + 1U;
  }
  return false;
}

/* Some name of the table starts at `i`. */
static inline bool femu_diag_listed(_array const uint8_t *t, size_t n, _array const uint8_t *s, size_t len, size_t i, bool key)
  _requires(n <= t._length && len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_LISTED(t, n, 0, s, len, i, key))
{
  size_t a = 0U;
  while (a < n)
    _invariant(a <= n && n <= t._length && i <= len && len <= s._length)
    _invariant(FEMU_DIAG_LISTED(t, n, a, s, len, i, key) == FEMU_DIAG_LISTED(t, n, 0, s, len, i, key))
    _decreases(n - a)
  {
    if (femu_diag_named(t, n, a, s, len, i, key)) return true;
    size_t end = femu_svc_find(t, a, n, 0U);
    _ghost_stmt(FemuDiagRedact.zero_is (reveal val_t) $(a) $(n) $(end));
    if (end >= n) return false;
    a = end + 1U;
  }
  return false;
}

static inline bool femu_diag_bearer(_array const uint8_t *s, size_t len, size_t i)
  _requires(len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_BEARER(s, len, i))
{
  if (len - i < 6U) return false;
  if (femu_svc_lower(s[i]) != 98U) return false;
  if (femu_svc_lower(s[i + 1U]) != 101U) return false;
  if (femu_svc_lower(s[i + 2U]) != 97U) return false;
  if (femu_svc_lower(s[i + 3U]) != 114U) return false;
  if (femu_svc_lower(s[i + 4U]) != 101U) return false;
  return femu_svc_lower(s[i + 5U]) == 114U;
}

/* A capital, a digit or a sign of base64 follows from `i` on, after small letters, `-` and `_` alone. */
static inline bool femu_diag_coded(_array const uint8_t *s, size_t len, size_t i)
  _requires(len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_CODED(s, len, i))
{
  size_t p = i;
  while (p < len)
    _invariant(p <= len && len <= s._length)
    _invariant(FEMU_DIAG_CODED(s, len, p) == FEMU_DIAG_CODED(s, len, i))
    _decreases(len - p)
  {
    uint8_t c = s[p];
    if ((c >= 65U && c <= 90U) || (c >= 48U && c <= 57U) || c == 43U || c == 47U || c == 61U) return true;
    if (!((c >= 97U && c <= 122U) || c == 45U || c == 95U)) return false;
    p = p + 1U;
  }
  return false;
}

/* Blanks alone stand from `i` on before a word that is coded past its first byte. */
static inline bool femu_diag_passed(_array const uint8_t *s, size_t len, size_t i)
  _requires(len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_PASSED(s, len, i))
{
  size_t p = i;
  while (p < len)
    _invariant(p <= len && len <= s._length)
    _invariant(FEMU_DIAG_PASSED(s, len, p) == FEMU_DIAG_PASSED(s, len, i))
    _decreases(len - p)
  {
    uint8_t c = s[p];
    if (c != 32U && c != 9U) {
      if (!femu_diag_opaque(c, false) && !femu_diag_opaque(c, true)) return false;
      return femu_diag_coded(s, len, p + 1U);
    }
    p = p + 1U;
  }
  return false;
}

/* The credentials of HTTP Basic start at `i`. */
static inline bool femu_diag_basic(_array const uint8_t *s, size_t len, size_t i)
  _requires(len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_BASIC(s, len, i))
{
  if (len - i < 6U) return false;
  if (femu_svc_lower(s[i]) != 98U) return false;
  if (femu_svc_lower(s[i + 1U]) != 97U) return false;
  if (femu_svc_lower(s[i + 2U]) != 115U) return false;
  if (femu_svc_lower(s[i + 3U]) != 105U) return false;
  if (femu_svc_lower(s[i + 4U]) != 99U) return false;
  if (s[i + 5U] != 32U && s[i + 5U] != 9U) return false;
  return femu_diag_passed(s, len, i + 6U);
}

/* An `@` follows from `i` on before the authority of the URL ends. */
static inline bool femu_diag_user(_array const uint8_t *s, size_t len, size_t i)
  _requires(len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_USER(s, len, i))
{
  size_t p = i;
  while (p < len)
    _invariant(p <= len && len <= s._length)
    _invariant(FEMU_DIAG_USER(s, len, p) == FEMU_DIAG_USER(s, len, i))
    _decreases(len - p)
  {
    uint8_t c = s[p];
    if (c == 64U) return true;
    if (c == 47U || c == 63U || c == 35U || c == 34U || c == 32U || (c >= 9U && c <= 13U)) return false;
    p = p + 1U;
  }
  return false;
}

/* The `://` of a URL that names a user, and so may hold a password, starts at `i`. */
static inline bool femu_diag_url(_array const uint8_t *s, size_t len, size_t i)
  _requires(len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_URL(s, len, i))
{
  if (len - i < 3U) return false;
  if (s[i] != 58U) return false;
  if (s[i + 1U] != 47U) return false;
  if (s[i + 2U] != 47U) return false;
  return femu_diag_user(s, len, i + 3U);
}

static inline bool femu_diag_secret(_array const uint8_t *t, size_t n, _array const uint8_t *s, size_t len, size_t i, bool key)
  _requires(n <= t._length && len <= s._length && i <= len)
  _ensures(return == FEMU_DIAG_SECRET(t, n, s, len, i, key))
{
  if (femu_diag_bearer(s, len, i)) return true;
  if (femu_diag_basic(s, len, i)) return true;
  if (femu_diag_url(s, len, i)) return true;
  if (femu_diag_listed(t, n, s, len, i, key)) return true;
  if (femu_diag_runs(s, len, i, 40U, false)) return true;
  return femu_diag_runs(s, len, i, 64U, true);
}

/* How much of a text may be shown: up to its first secret, or all `len` bytes when it holds none. `key` says that the
 * text is the name of a value (a JSON member's), so its end counts as a separator. No byte at or after a secret is
 * ever inside the shown part, and nothing is withheld without one. */
static inline size_t femu_diag_cut(_array const uint8_t *t, size_t n, _array const uint8_t *s, size_t len, bool key)
  _requires(n <= t._length && len <= s._length)
  _ensures(return <= len && (_specint)return == FEMU_DIAG_CUT(t, n, s, len, 0, key))
  _ensures(_forall(size_t p, p < return ==> !FEMU_DIAG_SECRET(t, n, s, len, p, key)))
  _ensures(_forall(size_t p, p < return ==> !FEMU_DIAG_BEARER(s, len, p)))
  _ensures(_forall(size_t p, p < return ==> !FEMU_DIAG_BASIC(s, len, p)))
  _ensures(_forall(size_t p, p < return ==> !FEMU_DIAG_URL(s, len, p)))
  _ensures(return < len ==> FEMU_DIAG_SECRET(t, n, s, len, return, key))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && n <= t._length && len <= s._length)
    _invariant(FEMU_DIAG_CUT(t, n, s, len, i, key) == FEMU_DIAG_CUT(t, n, s, len, 0, key))
    _invariant(_forall(size_t p, p < i ==> !FEMU_DIAG_SECRET(t, n, s, len, p, key)))
    _decreases(len - i)
  {
    if (femu_diag_secret(t, n, s, len, i, key)) return i;
    i = i + 1U;
  }
  return len;
}

/* The marker of a PEM block at `i`, in any case: 2 for `-----BEGIN`, 1 for `-----END`, 0 for none. */
static inline uint32_t femu_diag_marker(_array const uint8_t *s, size_t len, size_t i)
  _requires(len <= s._length && i <= len)
  _ensures((_specint)return == FEMU_DIAG_MARKER(s, len, i))
{
  if (len - i < 8U) return 0U;
  if (s[i] != 45U) return 0U;
  if (s[i + 1U] != 45U) return 0U;
  if (s[i + 2U] != 45U) return 0U;
  if (s[i + 3U] != 45U) return 0U;
  if (s[i + 4U] != 45U) return 0U;
  uint8_t a = femu_svc_lower(s[i + 5U]), b = femu_svc_lower(s[i + 6U]), c = femu_svc_lower(s[i + 7U]);
  if (a == 101U && b == 110U && c == 100U) return 1U;
  if (a != 98U || b != 101U || c != 103U) return 0U;
  if (len - i < 10U) return 0U;
  if (femu_svc_lower(s[i + 8U]) != 105U) return 0U;
  return femu_svc_lower(s[i + 9U]) == 110U ? 2U : 0U;
}

/* The last marker of a line, which says whether a PEM block is open after it. */
static inline uint32_t femu_diag_markers(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures((_specint)return == FEMU_DIAG_MARKERS(s, len, 0, 0U))
{
  size_t i = 0U;
  uint32_t seen = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(FEMU_DIAG_MARKERS(s, len, i, seen) == FEMU_DIAG_MARKERS(s, len, 0, 0U))
    _decreases(len - i)
  {
    uint32_t found = femu_diag_marker(s, len, i);
    seen = found == 0U ? seen : found;
    i = i + 1U;
  }
  return seen;
}

/* What the record after this one may show. A worker's raw output is recorded line by line, so the value of a name can
 * stand on the next line and a PEM body fills many: 0 the next record is judged by itself, 1 it is withheld whole,
 * 2 every record is withheld until one closes the PEM block. `marker` is the last one of this record. */
static inline uint32_t femu_diag_carry(uint32_t held, bool cut, uint32_t marker)
  _ensures(return == (marker == 1 ? 0 : ((marker == 2 || held == 2) ? 2 : (cut ? 1 : 0))))
{
  if (marker == 1U) return 0U;
  if (marker == 2U || held == 2U) return 2U;
  return cut ? 1U : 0U;
}

/* Milliseconds since `started`; 0 when the clock reads less, or could not be read. */
static inline uint64_t femu_diag_elapsed(uint64_t now, uint64_t started)
  _ensures((_specint)return == (now >= started ? (_specint)now - (_specint)started : 0))
{
  if (now < started) return 0U;
  return now - started;
}

/* Which list of the bundle a record of the Functions log belongs to, from what its severity is: 0 none, 1 the
 * errors (a worker's raw output included: a crash is reported there), 2 the warnings. */
static inline uint32_t femu_diag_log_list(bool error, bool raw, bool warning)
  _ensures(return == ((error || raw) ? 1 : (warning ? 2 : 0)))
{
  if (error || raw) return 1U;
  return warning ? 2U : 0U;
}

/* A record of the log is listed when it is of the wanted list and among the newest, from `start` on. */
static inline bool femu_diag_listing(uint32_t at, uint32_t start, uint32_t list, uint32_t wanted)
  _ensures(return == (at >= start && list == wanted))
{
  if (at < start) return false;
  return list == wanted;
}

/* A raw line shows nothing while the lines before it hold it back (femu_diag_carry). */
static inline bool femu_diag_withheld(bool raw, uint32_t held)
  _ensures(return == (raw && held != 0))
{
  if (!raw) return false;
  return held != 0U;
}

/* How many missing indexes a report stands for that the bundle does not list: those an overflow record counts, or the
 * report itself once the list or the bundle is full. 0: it is listed. */
static inline uint64_t femu_diag_index_left(uint64_t dropped, bool full)
  _ensures(return == (dropped != 0 ? dropped : (full ? 1 : 0)))
{
  if (dropped != 0U) return dropped;
  return full ? 1U : 0U;
}

/* How a JSON value is written: 1 as a text, which is redacted, 2 and 3 item by item, 0 as it is (a number, a truth value
 * or null). */
static inline uint32_t femu_diag_value_form(bool text, bool array, bool object)
  _ensures(return == (text ? 1 : (array ? 2 : (object ? 3 : 0))))
{
  if (text) return 1U;
  if (array) return 2U;
  return object ? 3U : 0U;
}

/* Why the bundle is refused: 0 it is served, 403 the control token is missing, 405 the method does not read. */
static inline uint32_t femu_diag_refusal(bool token, bool get)
  _ensures(return == (!token ? 403 : (!get ? 405 : 0)))
{
  if (!token) return 403U;
  return get ? 0U : 405U;
}

#endif
