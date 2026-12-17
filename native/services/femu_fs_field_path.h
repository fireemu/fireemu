#ifndef FEMU_FS_FIELD_PATH_H
#define FEMU_FS_FIELD_PATH_H
/* The scans inside `FieldPath::parse` (`field_path.rs`): an unquoted segment `[A-Za-z_][A-Za-z0-9_]*`, and a
 * backtick-quoted one whose only escapes are `` \` `` and `\\`. Proved; the caller turns a stop into a fault. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(FsQuoted,
  (* The byte at i, or zero past the end *)
  let byte (s: Seq.seq FStar.UInt8.t) (i: nat) : int = if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0

  (* How far the scan of a quoted segment moves at i: 0 stops it (a backtick, or a backslash that escapes nothing),
     2 for an escape, 1 for any other byte *)
  let width (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : nat =
    if byte s i = 96 then 0
    else if byte s i = 92 then (if i + 1 < n && (byte s (i + 1) = 96 || byte s (i + 1) = 92) then 2 else 0)
    else 1

  (* A C0, DEL or C1 control in UTF-8 at i *)
  let control (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) =
    byte s i < 32 || byte s i = 127 || (byte s i = 194 && i + 1 < n && 128 <= byte s (i + 1) && byte s (i + 1) <= 159)

  (* Where the scan from i stops: the end, a closing backtick, or a backslash that escapes nothing *)
  let rec stop_at (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if n > i then n - i else 0)) =
    if i >= n || width s n i = 0 then i else stop_at s n (i + width s n i)

  (* The escapes the scan from i passes before it stops *)
  let rec escape_count (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if n > i then n - i else 0)) =
    if i >= n || width s n i = 0 then 0
    else (if width s n i = 2 then 1 else 0) + escape_count s n (i + width s n i)

  (* The first control the scan from i passes outside an escape, or n *)
  let rec control_pos (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if n > i then n - i else 0)) =
    if i >= n || width s n i = 0 then n
    else if width s n i = 1 && control s n i then i
    else control_pos s n (i + width s n i)

  (* The escapes the scan from i passes before that control *)
  let rec control_escape_count (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat)
    : Tot nat (decreases (if n > i then n - i else 0)) =
    if i >= n || width s n i = 0 then 0
    else if width s n i = 1 && control s n i then 0
    else (if width s n i = 2 then 1 else 0) + control_escape_count s n (i + width s n i)
  (* Decoding the content of a quoted segment from i up to hi, where an escape stands for the byte after its backslash *)
  let step (s: Seq.seq FStar.UInt8.t) (hi: nat) (i: nat) : nat = if byte s i = 92 && i + 1 < hi then 2 else 1

  let rec decoded_len (s: Seq.seq FStar.UInt8.t) (hi: nat) (i: nat) : Tot nat (decreases (if hi > i then hi - i else 0)) =
    if i >= hi then 0 else 1 + decoded_len s hi (i + step s hi i)

  (* The byte at j of the decoded content, zero outside it *)
  let rec decoded_byte (s: Seq.seq FStar.UInt8.t) (hi: nat) (i: nat) (j: int)
    : Tot int (decreases (if hi > i then hi - i else 0)) =
    if i >= hi || j < 0 then 0
    else if j = 0 then byte s (i + step s hi i - 1)
    else decoded_byte s hi (i + step s hi i) (j - 1)
  (* The first dot at or after i, or n *)
  let rec dot_from (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat) : Tot nat (decreases (if n > i then n - i else 0)) =
    if i >= n then i else if byte s i = 46 then i else dot_from s n (i + 1)

  let rec stop_at_bounds (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat)
    : Lemma (ensures i <= stop_at s n i /\ (i <= n ==> stop_at s n i <= n)) (decreases (if n > i then n - i else 0)) =
    if i >= n || width s n i = 0 then () else stop_at_bounds s n (i + width s n i)

  let rec dot_from_bounds (s: Seq.seq FStar.UInt8.t) (n: nat) (i: nat)
    : Lemma (ensures i <= dot_from s n i /\ (i <= n ==> dot_from s n i <= n)) (decreases (if n > i then n - i else 0)) =
    if i >= n || byte s i = 46 then () else dot_from_bounds s n (i + 1)

  (* The segment at pos: where its content ends, its decoded length, and where the next segment starts *)
  let seg_end (s: Seq.seq FStar.UInt8.t) (n: nat) (pos: nat) : nat =
    if byte s pos = 96 then stop_at s n (pos + 1) else dot_from s n pos

  let seg_len (s: Seq.seq FStar.UInt8.t) (n: nat) (pos: nat) : nat =
    let v : int = if byte s pos = 96 then seg_end s n pos - (pos + 1) - escape_count s n (pos + 1) else seg_end s n pos - pos in
    if v < 0 then 0 else v

  let next_at (s: Seq.seq FStar.UInt8.t) (n: nat) (pos: nat) : nat =
    let hi = seg_end s n pos in
    if hi >= n then n
    else if byte s pos = 96 then (if hi + 1 < n && byte s (hi + 1) = 46 then hi + 2 else hi + 1)
    else hi + 1

  (* The decoded length of the path from pos: its segments and the dot before each segment after the first *)
  let rec path_len (s: Seq.seq FStar.UInt8.t) (n: nat) (pos: nat) : Tot nat (decreases (if n > pos then n - pos else 0)) =
    if pos >= n then 0
    else begin
      stop_at_bounds s n (pos + 1);
      dot_from_bounds s n pos;
      seg_len s n pos + (if pos > 0 then 1 else 0) + path_len s n (next_at s n pos)
    end
);

/* The scan of the quoted segment from `i` by the specification above. */
#define FEMU_FS_FPQ(f, i) (_specint)_inline_pulse(FsQuoted.f (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i)))
/* The decoded length of the path from `i`. */
#define FEMU_FS_FPQ_PATH(i) (_specint)_inline_pulse(FsQuoted.path_len (reveal val_s) (SizeT.v $(n)) (SizeT.v $(i)))
#define FEMU_FS_FPQ_WHOLE_PATH (_specint)_inline_pulse(FsQuoted.path_len (reveal val_s) (SizeT.v $(n)) 0)
/* The same from the byte after `at`. */
#define FEMU_FS_FPQ_AFTER(f, at) (_specint)_inline_pulse(FsQuoted.f (reveal val_s) (SizeT.v $(n)) (SizeT.v $(at) + 1))
/* The decoded content of `s[i..hi)`: its length, and its byte at `j - k`. */
#define FEMU_FS_FPD_LEN(i) (_specint)_inline_pulse(FsQuoted.decoded_len (reveal val_s) (SizeT.v $(hi)) (SizeT.v $(i)))
#define FEMU_FS_FPD_AT(i, j) \
  (_specint)_inline_pulse(FsQuoted.decoded_byte (reveal val_s) (SizeT.v $(hi)) (SizeT.v $(i)) (SizeT.v $(j)))
#define FEMU_FS_FPD_BYTE(i, j, k) \
  (_specint)_inline_pulse(FsQuoted.decoded_byte (reveal val_s) (SizeT.v $(hi)) (SizeT.v $(i)) (SizeT.v $(j) - SizeT.v $(k)))

/* A Unicode C0, DEL or C1 control in UTF-8 at `j`, as `femu_fs_field_control_byte` reads it with zero after the end. */
#define FEMU_FS_FP_CONTROL_AT(s, n, j) \
  ((s)[j] < 32 || (s)[j] == 127 || ((s)[j] == 194 && j + 1 < n && 128 <= (s)[j + 1] && (s)[j + 1] <= 159))
/* A byte that may stand at position `j` of an unquoted segment that starts at `st`. */
#define FEMU_FS_FP_IDENT_AT(c, j, st) \
  (((c) >= 65 && (c) <= 90) || ((c) >= 97 && (c) <= 122) || (c) == 95 || ((j) != (st) && (c) >= 48 && (c) <= 57))

/* The end of the unquoted segment that starts at `st`: the first position that is the end of the text or holds a byte
 * the segment may not hold there (a dot among them). */
static inline size_t femu_fs_fp_ident_end(_array const uint8_t *s, size_t n, size_t st)
  _requires(st <= n && n <= s._length)
  _ensures(st <= return && return <= n)
  _ensures(_forall(size_t j, (st <= j && j < return) ==> FEMU_FS_FP_IDENT_AT(s[j], j, st)))
  _ensures(return < n ==> !FEMU_FS_FP_IDENT_AT(s[return], return, st))
{
  size_t i = st;
  while (i < n)
    _invariant(st <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (st <= j && j < i) ==> FEMU_FS_FP_IDENT_AT(s[j], j, st)))
    _decreases(n - i)
  {
    uint8_t c = s[i];
    if (!FEMU_FS_FP_IDENT_AT(c, i, st)) return i;
    i++;
  }
  return n;
}

/* What the byte at `i` of a quoted segment does: 0 closes it (a backtick), 1 is a backslash that escapes nothing a
 * quoted segment may escape, 2 starts an escape of two bytes, 3 is a byte of the segment. */
static inline uint32_t femu_fs_fp_quoted_token(_array const uint8_t *s, size_t n, size_t i)
  _requires(i < n && n <= s._length)
  _ensures(return <= 3)
  _ensures((return == 0) == (s[i] == 96))
  _ensures((return == 1) == (s[i] == 92 && (i + 1 == n || (s[i + 1] != 96 && s[i + 1] != 92))))
  _ensures((return == 2) == (s[i] == 92 && i + 1 < n && (s[i + 1] == 96 || s[i + 1] == 92)))
  _ensures((return == 3) == (s[i] != 96 && s[i] != 92))
{
  uint8_t c = s[i];
  if (c == 96U) return 0U;
  if (c != 92U) return 3U;
  if (i + 1U < n && (s[i + 1U] == 96U || s[i + 1U] == 92U)) return 2U;
  return 1U;
}

/* Whether the byte at `i` starts a control character. */
static inline bool femu_fs_fp_control_at(_array const uint8_t *s, size_t n, size_t i)
  _requires(i < n && n <= s._length)
  _ensures(return == FEMU_FS_FP_CONTROL_AT(s, n, i))
{
  uint8_t c = s[i];
  if (c < 32U || c == 127U) return true;
  return c == 194U && i + 1U < n && s[i + 1U] >= 128U && s[i + 1U] <= 159U;
}

/* The first control seen so far: `at` when one was seen before `i` (`at < n`), else `i` when the byte there starts one,
 * else `n`. */
static inline size_t femu_fs_fp_note_control(_array const uint8_t *s, size_t n, size_t i, size_t at)
  _requires(i < n && n <= s._length && at <= n)
  _ensures(at < n ==> return == at)
  _ensures((at == n && FEMU_FS_FP_CONTROL_AT(s, n, i)) ==> return == i)
  _ensures((at == n && !FEMU_FS_FP_CONTROL_AT(s, n, i)) ==> return == n)
{
  if (at < n) return at;
  return femu_fs_fp_control_at(s, n, i) ? i : n;
}

/* Scans the quoted segment whose first byte after the opening backtick is at `st`. Returns where the scan stopped: the
 * end of the text (unterminated), the closing backtick, or a backslash that escapes nothing. `*escapes` counts the
 * escapes before the stop. `*control_at` is the first control byte outside an escape, or `n` when there is none, and
 * `*control_escapes` the escapes before it. */
static inline size_t femu_fs_fp_quoted_scan(_array const uint8_t *s, size_t n, size_t st, _out size_t *escapes,
                                            _out size_t *control_at, _out size_t *control_escapes)
  _requires(st <= n && n <= s._length)
  _ensures(st <= return && return <= n)
  _ensures((_specint)return == FEMU_FS_FPQ(stop_at, st))
  _ensures((_specint)*escapes == FEMU_FS_FPQ(escape_count, st) && 2 * *escapes + st <= return)
  _ensures((_specint)*control_at == FEMU_FS_FPQ(control_pos, st))
  _ensures(*control_at < n ==> (_specint)*control_escapes == FEMU_FS_FPQ(control_escape_count, st))
{
  size_t i = st;
  size_t count = 0U;
  size_t at = n;
  size_t before = 0U;
  *escapes = 0U;
  *control_at = n;
  *control_escapes = 0U;
  while (i < n)
    _invariant(st <= i && i <= n && n <= s._length && at <= n && 2 * count + st <= i && before <= count)
    _invariant(FEMU_FS_FPQ(stop_at, i) == FEMU_FS_FPQ(stop_at, st))
    _invariant((_specint)count + FEMU_FS_FPQ(escape_count, i) == FEMU_FS_FPQ(escape_count, st))
    _invariant(at < n ==> ((_specint)at == FEMU_FS_FPQ(control_pos, st) && (_specint)before == FEMU_FS_FPQ(control_escape_count, st)))
    _invariant(at == n ==> (FEMU_FS_FPQ(control_pos, i) == FEMU_FS_FPQ(control_pos, st) &&
                            (_specint)count + FEMU_FS_FPQ(control_escape_count, i) == FEMU_FS_FPQ(control_escape_count, st)))
    _decreases(n - i)
  {
    uint32_t token = femu_fs_fp_quoted_token(s, n, i);
    if (token <= 1U) {
      *escapes = count;
      *control_at = at;
      *control_escapes = before;
      return i;
    }
    /* A backslash is no control, so an escape leaves `at` alone. */
    size_t found = femu_fs_fp_note_control(s, n, i, at);
    if (found < at) before = count;
    at = found;
    /* An escape is two bytes wide, any other byte one. */
    size_t escape = token == 2U ? 1U : 0U;
    count = count + escape;
    i = i + 1U + escape;
  }
  *escapes = count;
  *control_at = at;
  *control_escapes = before;
  return i;
}

/* The first dot of `s[pos..n)`, or `n`. */
static inline size_t femu_fs_fp_dot_at(_array const uint8_t *s, size_t n, size_t pos)
  _requires(pos <= n && n <= s._length)
  _ensures(pos <= return && return <= n)
  _ensures(return < n ==> s[return] == 46)
  _ensures(_forall(size_t j, (pos <= j && j < return) ==> s[j] != 46))
  _ensures((_specint)return == FEMU_FS_FPQ(dot_from, pos))
{
  size_t i = pos;
  while (i < n)
    _invariant(pos <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (pos <= j && j < i) ==> s[j] != 46))
    _invariant(FEMU_FS_FPQ(dot_from, i) == FEMU_FS_FPQ(dot_from, pos))
    _decreases(n - i)
  {
    if (s[i] == 46U) return i;
    i++;
  }
  return n;
}

/* The segment of the field path `s[0..n)` that starts at `pos`: its raw content `s[*lo..*hi)`, and `*next`, where the
 * segment after it starts (past the dot). A quoted segment (the return) ends where `femu_fs_fp_quoted_scan` stops; an
 * unquoted one at the first dot. */
static inline bool femu_fs_fp_segment(_array const uint8_t *s, size_t n, size_t pos, _out size_t *lo, _out size_t *hi,
                                      _out size_t *next)
  _requires(pos < n && n <= s._length)
  _ensures(return == (s[pos] == 96))
  _ensures(*lo <= *hi && *hi <= n && pos < *next && *next <= n)
  _ensures(return ==> (*lo == pos + 1 && (_specint)*hi == FEMU_FS_FPQ_AFTER(stop_at, pos)))
  _ensures((return && *hi == n) ==> *next == n)
  _ensures((return && *hi < n && *hi + 1 < n && s[*hi + 1] == 46) ==> *next == *hi + 2)
  _ensures((return && *hi < n && !(*hi + 1 < n && s[*hi + 1] == 46)) ==> *next == *hi + 1)
  _ensures(!return ==> (*lo == pos && (*hi < n ==> s[*hi] == 46) && _forall(size_t j, (pos <= j && j < *hi) ==> s[j] != 46)))
  _ensures(!return ==> ((*hi == n ==> *next == n) && (*hi < n ==> *next == *hi + 1)))
  _ensures((_specint)*hi == FEMU_FS_FPQ(seg_end, pos) && (_specint)*next == FEMU_FS_FPQ(next_at, pos))
{
  *lo = pos;
  *hi = pos;
  *next = n;
  if (s[pos] != 96U) {
    size_t dot = femu_fs_fp_dot_at(s, n, pos);
    *hi = dot;
    *next = dot < n ? dot + 1U : n;
    return false;
  }
  size_t escapes;
  size_t control_at;
  size_t control_escapes;
  size_t end = femu_fs_fp_quoted_scan(s, n, pos + 1U, &escapes, &control_at, &control_escapes);
  *lo = pos + 1U;
  *hi = end;
  if (end == n) return true;
  bool dot_after = end + 1U < n && s[end + 1U] == 46U;
  *next = dot_after ? end + 2U : end + 1U;
  return true;
}

/* Whether the field path `s[0..n)` decodes to at most `limit` bytes, its segments and the dots between them. */
static inline bool femu_fs_fp_fits(_array const uint8_t *s, size_t n, size_t limit)
  _requires(n <= s._length)
  _ensures(return == (FEMU_FS_FPQ_WHOLE_PATH <= (_specint)limit))
{
  size_t total = 0U;
  size_t position = 0U;
  while (position < n)
    _invariant(position <= n && n <= s._length && total <= limit)
    _invariant((_specint)total + FEMU_FS_FPQ_PATH(position) == FEMU_FS_FPQ_WHOLE_PATH)
    _decreases(n - position)
  {
    size_t lo;
    size_t hi;
    size_t next;
    bool quoted = femu_fs_fp_segment(s, n, position, &lo, &hi, &next);
    /* Only a quoted segment is scanned for escapes: scanning an unquoted one would read to the end of the path, and
     * the loop would take time proportional to the path's length times its number of segments. */
    size_t decoded = hi - lo;
    if (quoted) {
      size_t escapes;
      size_t control_at;
      size_t control_escapes;
      (void)femu_fs_fp_quoted_scan(s, n, lo, &escapes, &control_at, &control_escapes);
      decoded = (hi - lo) - escapes;
    }
    size_t dot = position > 0U ? 1U : 0U;
    if (decoded > limit - total) return false;
    if (dot > limit - total - decoded) return false;
    total = total + decoded + dot;
    position = next;
  }
  return true;
}

/* Writes the decoded content of the quoted segment `s[lo..hi)` to `out` and returns its length. */
static inline size_t femu_fs_fp_unescape(_array const uint8_t *s, size_t lo, size_t hi, _array uint8_t *out)
  _requires(lo <= hi && hi <= s._length && hi - lo <= out._length)
  _ensures((_specint)return == FEMU_FS_FPD_LEN(lo))
  _ensures(_forall(size_t j, j < return ==> (_specint)out[j] == FEMU_FS_FPD_AT(lo, j)))
{
  size_t i = lo;
  size_t k = 0U;
  while (i < hi)
    _invariant(lo <= i && i <= hi && hi <= s._length && hi - lo <= out._length && k <= i - lo)
    _invariant((_specint)k + FEMU_FS_FPD_LEN(i) == FEMU_FS_FPD_LEN(lo))
    _invariant(_forall(size_t j, j < k ==> (_specint)out[j] == FEMU_FS_FPD_AT(lo, j)))
    _invariant(_forall(size_t j, j >= k ==> FEMU_FS_FPD_AT(lo, j) == FEMU_FS_FPD_BYTE(i, j, k)))
    _decreases(hi - i)
  {
    size_t escape = (s[i] == 92U && i + 1U < hi) ? 1U : 0U;
    out[k] = s[i + escape];
    k = k + 1U;
    i = i + 1U + escape;
  }
  return k;
}

/* How many bytes of `s[0..n)` production echoes in a refusal (`codec.rs` `echo`): all of a text of at most 1024 bytes,
 * else 1024 cut back to the start of a UTF-8 character; `*cut` tells which. */
static inline size_t femu_fs_echo_len(_array const uint8_t *s, size_t n, _out bool *cut)
  _requires(n <= s._length)
  _ensures(*cut == (n > 1024))
  _ensures(n <= 1024 ==> return == n)
  _ensures(n > 1024 ==> (return <= 1024 && (return == 0 || s[return] < 128 || s[return] >= 192)))
  _ensures(n > 1024 ==> _forall(size_t j, (return < j && j <= 1024) ==> (s[j] >= 128 && s[j] < 192)))
{
  if (n <= 1024U) {
    *cut = false;
    return n;
  }
  size_t k = 1024U;
  while (k > 0U && s[k] >= 128U && s[k] < 192U)
    _invariant(k <= 1024 && 1024 < n && n <= s._length)
    _invariant(_forall(size_t j, (k < j && j <= 1024) ==> (s[j] >= 128 && s[j] < 192)))
    _decreases(k)
  {
    k--;
  }
  *cut = true;
  return k;
}

#endif
