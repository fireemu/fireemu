#ifndef FEMU_EVENTARC_TEXT_H
#define FEMU_EVENTARC_TEXT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* `trail s n c`: where the run of `c` that ends `s[0..n)` starts. */
_include_pulse(EaTrim,
  let rec trail (s: FStar.Seq.seq FStar.UInt8.t) (n: nat) (c: int) : Tot nat (decreases n) =
    if n = 0 || n > FStar.Seq.length s then n
    else if FStar.UInt8.v (FStar.Seq.index s (n - 1)) = c then trail s (n - 1) c
    else n
)

/* Where the run of `c` that ends `s[0..n)` starts. */
static inline size_t femu_ea_trim_end(_array const uint8_t *s, size_t n, uint8_t c)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse(SizeT.v $(return) == EaTrim.trail (reveal val_s) (SizeT.v $(n)) (UInt8.v $(c))))
  _ensures(return <= n)
  _ensures(_forall(size_t k, (return <= k && k < n) ==> s[k] == c))
  _ensures(return == 0 || s[return - 1] != c)
{
  size_t t = n;
  while (t > 0U && s[t - 1U] == c)
    _invariant(t <= n && n <= s._length)
    _invariant((_Bool)_inline_pulse(EaTrim.trail (reveal val_s) (SizeT.v $(n)) (UInt8.v $(c)) ==
                                    EaTrim.trail (reveal val_s) (SizeT.v $(t)) (UInt8.v $(c))))
    _invariant(_forall(size_t k, (t <= k && k < n) ==> s[k] == c))
    _decreases(t)
  {
    t--;
  }
  return t;
}

/* Gregorian leap year. */
#define FEMU_EA_LEAP(y) ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0)

/* Days in month `m` (1..12) of year `y`. */
static inline int32_t femu_ea_days_in_month(int32_t y, int32_t m)
  _requires(y >= 1 && y <= 9999 && m >= 1 && m <= 12)
  _ensures(m == 2 ==> return == (FEMU_EA_LEAP(y) ? 29 : 28))
  _ensures((m == 4 || m == 6 || m == 9 || m == 11) ==> return == 30)
  _ensures((m == 1 || m == 3 || m == 5 || m == 7 || m == 8 || m == 10 || m == 12) ==> return == 31)
{
  if (m == 2) {
    if ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) return 29;
    return 28;
  }
  if (m == 4 || m == 6 || m == 9 || m == 11) return 30;
  return 31;
}

#define FEMU_EA_DIGIT(c) (c >= 48 && c <= 57)
#define FEMU_EA_D2(s, i) ((s[i] - 48) * 10 + (s[i + 1] - 48))
#define FEMU_EA_D4(s, i) ((s[i] - 48) * 1000 + (s[i + 1] - 48) * 100 + (s[i + 2] - 48) * 10 + (s[i + 3] - 48))
#define FEMU_EA_MONTH_DAYS(y, mo) (mo == 2 ? (FEMU_EA_LEAP(y) ? 29 : 28) : (mo == 4 || mo == 6 || mo == 9 || mo == 11) ? 30 : 31)

/* The two digits at `s[at]`, or false. */
static inline bool femu_ea_two_digits(_array const uint8_t *s, size_t at, _out int32_t *out)
  _requires(at < s._length && at + 1 < s._length)
  _ensures(return == (FEMU_EA_DIGIT(s[at]) && FEMU_EA_DIGIT(s[at + 1])))
  _ensures(return ==> (*out == FEMU_EA_D2(s, at) && *out >= 0 && *out <= 99))
  _ensures(!return ==> *out == 0)
{
  *out = 0;
  uint8_t a = s[at];
  uint8_t b = s[at + 1U];
  if (a < 48U || a > 57U) return false;
  if (b < 48U || b > 57U) return false;
  *out = ((int32_t)a - 48) * 10 + ((int32_t)b - 48);
  return true;
}

/* --- Base64 and timestamps of strict CloudEvents (femu_eventarc_strict.c) --- */

#define FEMU_EA_B64_CHAR(c)                                                                                          \
  ((c >= 65 && c <= 90) || (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c == 43 || c == 47 || c == 45 || c == 95)

/* `t` is where the trailing `=` signs of `s[0..len)` start. */
#define FEMU_EA_PAD_AT(text_, len_, t_)                                                                              \
  ((_Bool)_inline_pulse(SizeT.v $(t_) == EaTrim.trail (reveal val_##text_) (SizeT.v $(len_)) 61))

/* The decoded size of protobuf JSON bytes `s[0..len)` (prost's base64 rule: standard or URL alphabet, at most two
 * trailing pad signs, no dangling sixth bit group, a padded text a multiple of four characters), or false. */
static inline bool femu_ea_base64_size(_array const uint8_t *s, size_t len, _out size_t *out)
  _requires(len <= s._length)
  _ensures(_forall(size_t t, FEMU_EA_PAD_AT(s, len, t) ==>
                                 return == (len - t <= 2 && t % 4 != 1 && (len == t || len % 4 == 0) &&
                                            _forall(size_t k, k < t ==> FEMU_EA_B64_CHAR(s[k])))))
  _ensures(_forall(size_t t, (return && FEMU_EA_PAD_AT(s, len, t)) ==>
                                 *out == t / 4 * 3 + (t % 4 == 2 ? 1 : t % 4 == 3 ? 2 : 0)))
  _ensures(!return ==> *out == 0)
{
  *out = 0U;
  size_t t = femu_ea_trim_end(s, len, 61U);
  _assert(FEMU_EA_PAD_AT(s, len, t));
  if (len - t > 2U) return false;
  for (size_t i = 0U; i < t; i++)
    _invariant(i <= t && t <= len && len <= s._length && len - t <= 2 && *out == 0)
    _invariant(FEMU_EA_PAD_AT(s, len, t))
    _invariant(_forall(size_t k, k < i ==> FEMU_EA_B64_CHAR(s[k])))
  {
    uint8_t c = s[i];
    if (!FEMU_EA_B64_CHAR(c)) return false;
  }
  size_t rem = t % 4U;
  if (rem == 1U) return false;
  if (len != t && len % 4U != 0U) return false;
  size_t whole = t / 4U;
  size_t tail = rem == 2U ? 1U : rem == 3U ? 2U : 0U;
  *out = whole * 3U + tail;
  return true;
}

/* A strict timestamp text holds no byte above 0x7f, no space and no lower-case `t` or `z`. */
static inline bool femu_ea_ts_chars(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == _forall(size_t k, k < n ==> (s[k] <= 127 && s[k] != 32 && s[k] != 116 && s[k] != 122)))
{
  for (size_t i = 0U; i < n; i++)
    _invariant(i <= n && n <= s._length)
    _invariant(_forall(size_t k, k < i ==> (s[k] <= 127 && s[k] != 32 && s[k] != 116 && s[k] != 122)))
  {
    uint8_t c = s[i];
    if (c > 127U || c == 32U || c == 116U || c == 122U) return false;
  }
  return true;
}

/* "YYYY-MM-DDTHH:MM:SS": the separators stand at 4, 7, 10, 13 and 16. */
static inline bool femu_ea_ts_layout(_array const uint8_t *s, size_t n)
  _requires(n >= 20 && n <= s._length)
  _ensures(return == (s[4] == 45 && s[7] == 45 && s[10] == 84 && s[13] == 58 && s[16] == 58))
{
  (void)n;
  return s[4] == 45U && s[7] == 45U && s[10] == 84U && s[13] == 58U && s[16] == 58U;
}

/* A real calendar date of the years 1..9999. */
static inline bool femu_ea_date_ok(int32_t y, int32_t mo, int32_t d)
  _requires(y >= 0 && mo >= 0 && d >= 0)
  _ensures(return == (y >= 1 && y <= 9999 && mo >= 1 && mo <= 12 && d >= 1 && d <= FEMU_EA_MONTH_DAYS(y, mo)))
{
  if (y < 1 || y > 9999 || mo < 1 || mo > 12 || d < 1) return false;
  int32_t dim = femu_ea_days_in_month(y, mo);
  return d <= dim;
}

/* The proleptic Gregorian day number of y-m-d, 0 for 1970-01-01. */
#define FEMU_EA_YY(y, m) (0 + (_specint)y - (m <= 2 ? 1 : 0))
#define FEMU_EA_CIVIL(y, m, d)                                                                                       \
  (FEMU_EA_YY(y, m) / 400 * 146097 + FEMU_EA_YY(y, m) % 400 * 365 + FEMU_EA_YY(y, m) % 400 / 4 -                     \
   FEMU_EA_YY(y, m) % 400 / 100 + (153 * (0 + (_specint)m + (m > 2 ? -3 : 9)) + 2) / 5 + (_specint)d - 1 - 719468)

/* Days from 1970-01-01 to a proleptic Gregorian date (H. Hinnant's days_from_civil), for years 1..9999. */
static inline int64_t femu_ea_civil_days(int32_t y, int32_t m, int32_t d)
  _requires(y >= 1 && y <= 9999 && m >= 1 && m <= 12 && d >= 1 && d <= 31)
  _ensures(return == FEMU_EA_CIVIL(y, m, d))
  _ensures(return >= -719162 && return <= 2932896)
{
  int32_t yy = m <= 2 ? y - 1 : y;
  int32_t era = yy / 400;
  int32_t yoe = yy - era * 400;
  int32_t mp = m > 2 ? m - 3 : m + 9;
  int32_t doy = (153 * mp + 2) / 5 + d - 1;
  int32_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
  return (int64_t)era * 146097 + (int64_t)doe - 719468;
}

/* Seconds since the epoch of a day count, the seconds within the day and a zone offset, within 0001-01-01T00:00:00Z ..
 * 9999-12-31T23:59:59Z. */
static inline bool femu_ea_ts_seconds(int64_t days, int32_t secs, int32_t off, _out int64_t *out)
  _requires(days >= -719162 && days <= 2932896 && secs >= 0 && secs <= 86399 && off >= -86340 && off <= 86340)
  _ensures(return == ((_specint)days * 86400 + secs - off >= -62135596800 && (_specint)days * 86400 + secs - off <= 253402300799))
  _ensures(return ==> *out == (_specint)days * 86400 + secs - off)
  _ensures(!return ==> *out == 0)
{
  *out = 0;
  int64_t v = days * 86400 + (int64_t)secs - (int64_t)off;
  if (v < -62135596800LL || v > 253402300799LL) return false;
  *out = v;
  return true;
}

/* The zone of a timestamp at `pos`, the end of the seconds or of their fraction: "Z" as the last byte (offset 0), or
 * "+HH:MM" / "-HH:MM" ending the text with HH <= 23 and MM <= 59 (`*off` east of UTC, in seconds). */
static inline bool femu_ea_ts_zone(_array const uint8_t *s, size_t n, size_t pos, _out int32_t *off)
  _requires(pos <= n && n <= s._length)
  _ensures((pos + 1 == n && s[pos] == 90) ==> (return && *off == 0))
  _ensures(!(pos + 1 == n && s[pos] == 90) && !(pos + 6 == n && (s[pos] == 43 || s[pos] == 45) && s[pos + 3] == 58) ==>
           !return)
  _ensures((!(pos + 1 == n && s[pos] == 90) && pos + 6 == n && (s[pos] == 43 || s[pos] == 45) && s[pos + 3] == 58) ==>
           return == (FEMU_EA_DIGIT(s[pos + 1]) && FEMU_EA_DIGIT(s[pos + 2]) && FEMU_EA_DIGIT(s[pos + 4]) &&
                      FEMU_EA_DIGIT(s[pos + 5]) && (s[pos + 1] - 48) * 10 + (s[pos + 2] - 48) <= 23 &&
                      (s[pos + 4] - 48) * 10 + (s[pos + 5] - 48) <= 59))
  _ensures((return && pos + 6 == n) ==>
           *off == (s[pos] == 43 ? 1 : -1) * (((s[pos + 1] - 48) * 10 + (s[pos + 2] - 48)) * 3600 +
                                              ((s[pos + 4] - 48) * 10 + (s[pos + 5] - 48)) * 60))
  _ensures(return ==> (*off >= -86340 && *off <= 86340))
{
  *off = 0;
  if (n - pos == 1U && s[pos] == 90U) return true;
  if (n - pos != 6U) return false;
  if (s[pos] != 43U && s[pos] != 45U) return false;
  if (s[pos + 3U] != 58U) return false;
  int32_t th = 0;
  int32_t tm = 0;
  if (!femu_ea_two_digits(s, pos + 1U, &th)) return false;
  if (!femu_ea_two_digits(s, pos + 4U, &tm)) return false;
  if (th > 23 || tm > 59) return false;
  int32_t mag = th * 3600 + tm * 60;
  *off = s[pos] == 43U ? mag : -mag;
  return true;
}

/* `run s i n`: where the run of digits from `s[i]` inside `s[0..n)` ends. */
_include_pulse(EaDigits,
  let rec run (s: FStar.Seq.seq FStar.UInt8.t) (i: nat) (n: nat) : Tot (r: nat{r >= i}) (decreases (if i < n then n - i else 0)) =
    if i >= n || i >= FStar.Seq.length s then i
    else
      let d = FStar.UInt8.v (FStar.Seq.index s i) in
      if d >= 48 && d <= 57 then run s (i + 1) n else i
)

/* `frac s p i`: the nanoseconds of the fraction digits `s[p..i)`, the first worth 10^8. */
_include_pulse(EaFrac,
  let rec pw (k: nat) : Tot nat (decreases k) = if k = 0 then 100000000 else pw (k - 1) / 10
  let rec frac (s: FStar.Seq.seq FStar.UInt8.t) (p i: nat) : Tot int (decreases i) =
    if i <= p || i > FStar.Seq.length s then 0
    else frac s p (i - 1) + (FStar.UInt8.v (FStar.Seq.index s (i - 1)) - 48) * pw (i - 1 - p)
)

/* The fraction of a timestamp: the digits from `pos` (one to nine of them, else false) up to `*end`; `*nsec` is
 * their value in nanoseconds. */
static inline bool femu_ea_ts_fraction(_array const uint8_t *s, size_t n, size_t pos, _out size_t *end, _out uint32_t *nsec)
  _requires(pos <= n && n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == (EaDigits.run (reveal val_s) (SizeT.v $(pos)) (SizeT.v $(n)) > SizeT.v $(pos) &&
                                              EaDigits.run (reveal val_s) (SizeT.v $(pos)) (SizeT.v $(n)) - SizeT.v $(pos) <= 9)))
  _ensures(return ==> (_Bool)_inline_pulse(SizeT.v $(*end) == EaDigits.run (reveal val_s) (SizeT.v $(pos)) (SizeT.v $(n))))
  _ensures(return ==> (_Bool)_inline_pulse(UInt32.v $(*nsec) == EaFrac.frac (reveal val_s) (SizeT.v $(pos)) (SizeT.v $(*end))))
  _ensures(return ==> *nsec < 1000000000)
  _ensures(return ==> (*end > pos && *end <= n))
  _ensures(!return ==> (*end == pos && *nsec == 0))
{
  *end = pos;
  *nsec = 0U;
  size_t i = pos;
  uint32_t v = 0U;
  uint32_t mult = 100000000U;
  bool stop = false;
  while (i < n && i - pos < 10U && !stop)
    _invariant(pos <= i && i <= n && n <= s._length && i - pos <= 10 && *end == pos && *nsec == 0)
    _invariant((_Bool)_inline_pulse(EaDigits.run (reveal val_s) (SizeT.v $(pos)) (SizeT.v $(n)) ==
                                    EaDigits.run (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n))))
    _invariant(stop ==> (_Bool)_inline_pulse(EaDigits.run (reveal val_s) (SizeT.v $(i)) (SizeT.v $(n)) == SizeT.v $(i)))
    _invariant((_Bool)_inline_pulse(UInt32.v $(v) == EaFrac.frac (reveal val_s) (SizeT.v $(pos)) (SizeT.v $(i))))
    _invariant((_Bool)_inline_pulse(UInt32.v $(mult) == (if SizeT.v $(i) - SizeT.v $(pos) <= 9 then EaFrac.pw (SizeT.v $(i) - SizeT.v $(pos)) else 0)))
    _invariant(i - pos == 0 ==> mult == 100000000)
    _invariant(i - pos == 1 ==> mult == 10000000)
    _invariant(i - pos == 2 ==> mult == 1000000)
    _invariant(i - pos == 3 ==> mult == 100000)
    _invariant(i - pos == 4 ==> mult == 10000)
    _invariant(i - pos == 5 ==> mult == 1000)
    _invariant(i - pos == 6 ==> mult == 100)
    _invariant(i - pos == 7 ==> mult == 10)
    _invariant(i - pos == 8 ==> mult == 1)
    _invariant(i - pos >= 9 ==> mult == 0)
    _invariant((mult > 0 ==> v + 10 * (_specint)mult <= 1000000000) && (mult == 0 ==> v < 1000000000))
    _decreases(n - i + (stop ? 0 : 1))
  {
    uint8_t c = s[i];
    if (c < 48U || c > 57U) {
      stop = true;
    } else {
      v = v + ((uint32_t)c - 48U) * mult;
      mult = mult / 10U;
      i++;
    }
  }
  if (i == pos || i - pos > 9U) return false;
  *end = i;
  *nsec = v;
  return true;
}

/* The date "YYYY-MM-DD" that starts a timestamp of at least 20 bytes, when it exists: `*days` from 1970-01-01. */
static inline bool femu_ea_ts_day(_array const uint8_t *s, size_t n, _out int64_t *days)
  _requires(n >= 20 && n <= s._length)
  _ensures(return == (FEMU_EA_DIGIT(s[0]) && FEMU_EA_DIGIT(s[1]) && FEMU_EA_DIGIT(s[2]) && FEMU_EA_DIGIT(s[3]) &&
                      FEMU_EA_DIGIT(s[5]) && FEMU_EA_DIGIT(s[6]) && FEMU_EA_DIGIT(s[8]) && FEMU_EA_DIGIT(s[9]) &&
                      FEMU_EA_D4(s, 0) >= 1 && FEMU_EA_D2(s, 5) >= 1 && FEMU_EA_D2(s, 5) <= 12 && FEMU_EA_D2(s, 8) >= 1 &&
                      FEMU_EA_D2(s, 8) <= FEMU_EA_MONTH_DAYS(FEMU_EA_D4(s, 0), FEMU_EA_D2(s, 5))))
  _ensures(return ==> *days == FEMU_EA_CIVIL(FEMU_EA_D4(s, 0), FEMU_EA_D2(s, 5), FEMU_EA_D2(s, 8)))
  _ensures(return ==> (*days >= -719162 && *days <= 2932896))
  _ensures(!return ==> *days == 0)
{
  (void)n;
  *days = 0;
  int32_t c = 0;
  int32_t yy = 0;
  int32_t mo = 0;
  int32_t d = 0;
  if (!femu_ea_two_digits(s, 0U, &c)) return false;
  if (!femu_ea_two_digits(s, 2U, &yy)) return false;
  if (!femu_ea_two_digits(s, 5U, &mo)) return false;
  if (!femu_ea_two_digits(s, 8U, &d)) return false;
  int32_t y = c * 100 + yy;
  if (!femu_ea_date_ok(y, mo, d)) return false;
  *days = femu_ea_civil_days(y, mo, d);
  return true;
}

/* The time "HH:MM:SS" at `s[11]` of a timestamp of at least 20 bytes, when it exists: `*secs` within the day. */
static inline bool femu_ea_ts_time(_array const uint8_t *s, size_t n, _out int32_t *secs)
  _requires(n >= 20 && n <= s._length)
  _ensures(return == (FEMU_EA_DIGIT(s[11]) && FEMU_EA_DIGIT(s[12]) && FEMU_EA_DIGIT(s[14]) && FEMU_EA_DIGIT(s[15]) &&
                      FEMU_EA_DIGIT(s[17]) && FEMU_EA_DIGIT(s[18]) && FEMU_EA_D2(s, 11) <= 23 &&
                      FEMU_EA_D2(s, 14) <= 59 && FEMU_EA_D2(s, 17) <= 59))
  _ensures(return ==> *secs == FEMU_EA_D2(s, 11) * 3600 + FEMU_EA_D2(s, 14) * 60 + FEMU_EA_D2(s, 17))
  _ensures(return ==> (*secs >= 0 && *secs <= 86399))
  _ensures(!return ==> *secs == 0)
{
  (void)n;
  *secs = 0;
  int32_t h = 0;
  int32_t mi = 0;
  int32_t sec = 0;
  if (!femu_ea_two_digits(s, 11U, &h)) return false;
  if (!femu_ea_two_digits(s, 14U, &mi)) return false;
  if (!femu_ea_two_digits(s, 17U, &sec)) return false;
  if (h > 23 || mi > 59 || sec > 59) return false;
  *secs = h * 3600 + mi * 60 + sec;
  return true;
}

/* A strict CloudEvent timestamp (femu_ea_parse_rfc3339_ts): "YYYY-MM-DDTHH:MM:SS", an optional fraction of one to
 * nine digits, then "Z" or "+HH:MM" / "-HH:MM"; `*sec` since the epoch and `*nsec`. */
static inline bool femu_ea_ts_parse(_array const uint8_t *s, size_t n, _out int64_t *sec, _out uint32_t *nsec)
  _requires(n <= s._length)
  _ensures(n < 20 ==> !return)
  _ensures(return ==> (s[4] == 45 && s[7] == 45 && s[10] == 84 && s[13] == 58 && s[16] == 58))
  _ensures(return ==> _forall(size_t k, k < n ==> (s[k] <= 127 && s[k] != 32 && s[k] != 116 && s[k] != 122)))
  _ensures(return ==> (s[19] == 46 || s[19] == 90 || s[19] == 43 || s[19] == 45))
  _ensures((return && s[19] != 46) ==> *nsec == 0)
  _ensures((return && s[19] == 46) ==>
           (_Bool)_inline_pulse(UInt32.v $(*nsec) == EaFrac.frac (reveal val_s) 20 (EaDigits.run (reveal val_s) 20 (SizeT.v $(n)))))
  _ensures((return && n == 20) ==>
           *sec == FEMU_EA_CIVIL(FEMU_EA_D4(s, 0), FEMU_EA_D2(s, 5), FEMU_EA_D2(s, 8)) * 86400 +
                       FEMU_EA_D2(s, 11) * 3600 + FEMU_EA_D2(s, 14) * 60 + FEMU_EA_D2(s, 17))
  _ensures(return ==> (*sec >= -62135596800 && *sec <= 253402300799 && *nsec <= 999999999))
  _ensures(!return ==> (*sec == 0 && *nsec == 0))
{
  *sec = 0;
  *nsec = 0U;
  if (n < 20U) return false;
  if (!femu_ea_ts_chars(s, n)) return false;
  if (!femu_ea_ts_layout(s, n)) return false;
  int64_t days = 0;
  if (!femu_ea_ts_day(s, n, &days)) return false;
  int32_t secs = 0;
  if (!femu_ea_ts_time(s, n, &secs)) return false;
  size_t pos = 19U;
  uint32_t frac = 0U;
  if (s[19] == 46U) {
    if (!femu_ea_ts_fraction(s, n, 20U, &pos, &frac)) return false;
  }
  int32_t off = 0;
  if (!femu_ea_ts_zone(s, n, pos, &off)) return false;
  int64_t at = 0;
  if (!femu_ea_ts_seconds(days, secs, off, &at)) return false;
  *sec = at;
  *nsec = frac;
  return true;
}

/* PAL models plain char as Int8 and the scanner reads the same bytes as UInt8. */
#define FEMU_EA_TEXT_PAD(t) \
  ((_Bool)_inline_pulse(SizeT.v $(t) == EaTrim.trail (seq_map FStar.Int.Cast.int8_to_uint8 (reveal val_text)) (SizeT.v $(len)) 61))
#define FEMU_EA_TEXT_BYTE(k) \
  ((_specint)_inline_pulse(UInt8.v (Seq.index (seq_map FStar.Int.Cast.int8_to_uint8 (reveal val_text)) (SizeT.v $(k)))))

bool femu_ea_base64_len(_array const char *text, size_t len, _out size_t *out_len)
  _requires(len <= text._length)
  _ensures(_forall(size_t t, FEMU_EA_TEXT_PAD(t) ==>
                                 return == (len - t <= 2 && t % 4 != 1 && (len == t || len % 4 == 0) &&
                                            _forall(size_t k, k < t ==> (k < text._length && FEMU_EA_B64_CHAR(FEMU_EA_TEXT_BYTE(k)))))))
  _ensures(_forall(size_t t, (return && FEMU_EA_TEXT_PAD(t)) ==>
                                 *out_len == t / 4 * 3 + (t % 4 == 2 ? 1 : t % 4 == 3 ? 2 : 0)))
  _ensures(!return ==> *out_len == 0);

#undef FEMU_EA_TEXT_PAD
#undef FEMU_EA_TEXT_BYTE

bool femu_ea_parse_rfc3339_ts(_array const char *text, size_t len, _out int64_t *out_sec, _out uint32_t *out_nsec)
  _requires(len <= text._length)
  _ensures(return ==> len >= 20 && text[10] == 84 && text[13] == 58 && text[16] == 58)
  _ensures(return ==> *out_sec >= -62135596800 && *out_sec <= 253402300799 && *out_nsec <= 999999999)
  _ensures(return && text[19] != 46 ==> *out_nsec == 0)
  _ensures(!return ==> *out_sec == 0 && *out_nsec == 0);

#endif
