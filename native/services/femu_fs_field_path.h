#ifndef FEMU_FS_FIELD_PATH_H
#define FEMU_FS_FIELD_PATH_H
/* The scans inside `FieldPath::parse` (`field_path.rs`): an unquoted segment `[A-Za-z_][A-Za-z0-9_]*`, and a
 * backtick-quoted one whose only escapes are `` \` `` and `\\`. Proved; the caller turns a stop into a fault. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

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
  _ensures(return < n ==> (s[return] == 96 || (s[return] == 92 && (return + 1 == n || (s[return + 1] != 96 && s[return + 1] != 92)))))
  _ensures(_forall(size_t j, (st <= j && j < return && s[j] == 96) ==> (j > st && s[j - 1] == 92)))
  _ensures(_forall(size_t j, (st <= j && j < n) ==> s[j] != 92) ==> (*escapes == 0 && _forall(size_t j, (st <= j && j < return) ==> s[j] != 96)))
  _ensures(2 * *escapes + st <= return)
  _ensures(*control_at <= n)
  _ensures(*control_at < n ==> (st <= *control_at && *control_at < return && FEMU_FS_FP_CONTROL_AT(s, n, *control_at)))
  _ensures(*control_at < n ==> (*control_escapes <= *escapes && 2 * *control_escapes + st <= *control_at))
  _ensures(_forall(size_t j, (st <= j && j < return && j < *control_at && s[j] != 92 && s[j] != 96) ==> !FEMU_FS_FP_CONTROL_AT(s, n, j)))
{
  size_t i = st;
  size_t count = 0U;
  size_t at = n;
  size_t before = 0U;
  *escapes = 0U;
  *control_at = n;
  *control_escapes = 0U;
  while (i < n)
    _invariant(st <= i && i <= n && n <= s._length)
    _invariant(2 * count + st <= i)
    _invariant(at <= n && (at < n ==> (st <= at && at < i && before <= count && 2 * before + st <= at)))
    _invariant(at < n ==> FEMU_FS_FP_CONTROL_AT(s, n, at))
    _invariant(_forall(size_t j, (st <= j && j < i && s[j] == 96) ==> (j > st && s[j - 1] == 92)))
    _invariant(_forall(size_t j, (st <= j && j < n) ==> s[j] != 92) ==> (count == 0 && _forall(size_t j, (st <= j && j < i) ==> s[j] != 96)))
    _invariant(_forall(size_t j, (st <= j && j < i && j < at && s[j] != 92 && s[j] != 96) ==> !FEMU_FS_FP_CONTROL_AT(s, n, j)))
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
    size_t width = (size_t)(4U - token);
    count = count + (width - 1U);
    i = i + width;
  }
  *escapes = count;
  *control_at = at;
  *control_escapes = before;
  return i;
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
