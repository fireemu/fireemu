#ifndef FEMU_RTDB_RULES_READ_SCAN_H
#define FEMU_RTDB_RULES_READ_SCAN_H
/* Steps of the rules file's reader (femu_rtdb_rules_file.c) over the file's characters: reading one character with
 * its place, the hex digits of a JSON escape, and a slot of the set of sibling keys. Proved with C-with-PAL. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_rtdb_rules.h"
#include "pal.h"

/* The reader's place after `k` more characters of the text `s` (`n` characters) from `at` on, none read past the end:
 * `lines`, `columns` and `units` from the line, column and UTF-16 unit it stood at. */
_include_pulse(RtdbRulesPlace,
  module S = FStar.Seq
  let ch (s: S.seq FStar.UInt32.t) (j: nat) : int = if j < S.length s then FStar.UInt32.v (S.index s j) else (-1)
  let width (c: int) : r: nat{r <= 2} = if c < 0 then 0 else if c >= 65536 then 2 else 1
  let ends (s: S.seq FStar.UInt32.t) (at: nat) (k: nat) : nat =
    if at + k <= S.length s then at + k else if at <= S.length s then S.length s else at
  let rec lines (s: S.seq FStar.UInt32.t) (at: nat) (k: nat) (line: nat) : Tot (r: nat{r <= line + k}) (decreases k) =
    if k = 0 then line else lines s at (k - 1) line + (if ch s (at + k - 1) = 10 then 1 else 0)
  let rec columns (s: S.seq FStar.UInt32.t) (at: nat) (k: nat) (column: nat)
    : Tot (r: nat{r <= column + 2 * k}) (decreases k) =
    if k = 0 then column
    else if ch s (at + k - 1) = 10 then 1
    else columns s at (k - 1) column + width (ch s (at + k - 1))
  let rec units (s: S.seq FStar.UInt32.t) (at: nat) (k: nat) (unit0: nat) : Tot (r: nat{r <= unit0 + 2 * k}) (decreases k) =
    if k = 0 then unit0 else units s at (k - 1) unit0 + width (ch s (at + k - 1))
  (* What reading one character gives (`holds`: the name avoids the C macro). *)
  let holds (p: prop) : Lemma (requires p) (ensures p) = ()
  let one (s: S.seq FStar.UInt32.t) (at: nat) (line column unit0: nat)
    : Lemma (lines s at 1 line = (if ch s at = 10 then line + 1 else line)
             /\ columns s at 1 column = (if ch s at = 10 then 1 else column + width (ch s at))
             /\ units s at 1 unit0 = unit0 + width (ch s at)) =
    holds (lines s at 0 line = line);
    holds (columns s at 0 column = column);
    holds (units s at 0 unit0 = unit0)
  let hex (c: int) : r: int{0 <= r /\ r <= 16} =
    if 48 <= c && c <= 57 then c - 48
    else if 65 <= c && c <= 70 then c - 55
    else if 97 <= c && c <= 102 then c - 87
    else 16
  (* Digit `i` of the escape whose `u` stands at `at`. *)
  let digit (s: S.seq FStar.UInt32.t) (at: nat) (i: nat) : r: int{0 <= r /\ r <= 16} = hex (ch s (at + i + 1))
  (* How many characters reading its four digits takes: up to the first that is none. *)
  let reads (s: S.seq FStar.UInt32.t) (at: nat) : r: nat{1 <= r /\ r <= 4} =
    if digit s at 0 > 15 then 1 else if digit s at 1 > 15 then 2 else if digit s at 2 > 15 then 3 else 4
  let spelt (s: S.seq FStar.UInt32.t) (at: nat) : int =
    digit s at 0 * 4096 + digit s at 1 * 256 + digit s at 2 * 16 + digit s at 3
); /* (the `;` ends the block for scripts/check-proved-c.py) */

#define READ_PLACE(f, k, from) RtdbRulesPlace.f (reveal val_chars) (SizeT.v $(_old(*at))) (k) (SizeT.v $(_old(*from)))
#define READ_FITS(sum) ((_Bool)_inline_pulse(sum < Pulse.Lib.C.Palow.Target.addr_limit))
#define READ_ROOM(k)                                                                                                   \
  (READ_FITS(SizeT.v $(*line) + k) && READ_FITS(SizeT.v $(*column) + 2 * k) && READ_FITS(SizeT.v $(*units) + 2 * k))

/* Reads the character at `*at`, if any: one further, on the next line after a line feed, else one column on for each
 * of its UTF-16 units (columns count those, as the official emulator (Java) counts them). */
static inline void femu_rtdb_rules_read_char(_array const uint32_t *chars, size_t n, size_t *at, size_t *line,
                                             size_t *column, size_t *units)
  _requires(chars._length == n && *at <= n && READ_ROOM(1))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*at) = RtdbRulesPlace.ends (reveal val_chars) (SizeT.v $(_old(*at))) 1))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*line) = READ_PLACE(lines, 1, line)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*column) = READ_PLACE(columns, 1, column)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*units) = READ_PLACE(units, 1, units)))
{
  _ghost_stmt(RtdbRulesPlace.one (reveal val_chars) (SizeT.v val_at) (SizeT.v val_line) (SizeT.v val_column) (SizeT.v val_units));
  if (*at >= n) return;
  uint32_t c = chars[*at];
  uint32_t width = femu_rtdb_rules_utf16_len(c);
  *at = *at + 1U;
  *units = *units + width;
  if (c == 10U) {
    *line = *line + 1U;
    *column = 1U;
    return;
  }
  *column = *column + width;
}

/* Reads one character and answers the value of the hex digit the reader then stands on, 16 when it is none. */
static inline uint32_t femu_rtdb_rules_read_hex(_array const uint32_t *chars, size_t n, size_t *at, size_t *line,
                                                size_t *column, size_t *units)
  _requires(chars._length == n && *at <= n && READ_ROOM(1))
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) = RtdbRulesPlace.digit (reveal val_chars) (SizeT.v $(_old(*at))) 0))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*at) = RtdbRulesPlace.ends (reveal val_chars) (SizeT.v $(_old(*at))) 1))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*line) = READ_PLACE(lines, 1, line)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*column) = READ_PLACE(columns, 1, column)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*units) = READ_PLACE(units, 1, units)))
{
  femu_rtdb_rules_read_char(chars, n, at, line, column, units);
  size_t here = *at;
  if (here >= n) return 16U;
  return femu_rtdb_rules_hex_value(chars[here]);
}

#define ESCAPE(f) RtdbRulesPlace.f (reveal val_chars) (SizeT.v $(_old(*at)))

/* The four hex digits of a JSON `\uXXXX` escape, the reader on its `u`: their value in `*value`, the reader on the last
 * digit; false (and `*value` 0) with the reader on the first character that is no digit. */
static inline bool femu_rtdb_rules_unit_escape(_array const uint32_t *chars, size_t n, size_t *at, size_t *line,
                                               size_t *column, size_t *units, _out uint32_t *value)
  _requires(chars._length == n && *at < n && READ_ROOM(4))
  _ensures((_Bool)_inline_pulse($(return) = (ESCAPE(digit) 0 < 16 && ESCAPE(digit) 1 < 16 && ESCAPE(digit) 2 < 16 && ESCAPE(digit) 3 < 16)))
  _ensures((_Bool)_inline_pulse(UInt32.v $(*value) = (if $(return) then ESCAPE(spelt) else 0)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*at) = ESCAPE(ends) (ESCAPE(reads))))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*line) = READ_PLACE(lines, ESCAPE(reads), line)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*column) = READ_PLACE(columns, ESCAPE(reads), column)))
  _ensures((_Bool)_inline_pulse(SizeT.v $(*units) = READ_PLACE(units, ESCAPE(reads), units)))
{
  *value = 0U;
  uint32_t first = femu_rtdb_rules_read_hex(chars, n, at, line, column, units);
  if (first >= 16U) return false;
  uint32_t second = femu_rtdb_rules_read_hex(chars, n, at, line, column, units);
  if (second >= 16U) return false;
  uint32_t third = femu_rtdb_rules_read_hex(chars, n, at, line, column, units);
  if (third >= 16U) return false;
  uint32_t fourth = femu_rtdb_rules_read_hex(chars, n, at, line, column, units);
  if (fourth >= 16U) return false;
  *value = first * 4096U + second * 256U + third * 16U + fourth;
  return true;
}

/* The slot of an open-addressing set (0 is empty) that takes `entry`: the first empty one from `start` on, around the
 * end. There must be one. */
static inline size_t femu_rtdb_rules_slot_take(_array uint32_t *slots, size_t slot_count, size_t start, uint32_t entry)
  _requires(slots._length == slot_count && start < slot_count)
  _ensures(slots._length == slot_count && return < slot_count)
  _ensures(_old(slots[return]) == 0 && slots[return] == entry)
  _ensures(_forall(size_t j, (j < slot_count && j != return) ==> slots[j] == _old(slots[j])))
  _ensures(start <= return ==> _forall(size_t j, (start <= j && j < return) ==> _old(slots[j]) != 0))
  _ensures(return < start ==> _forall(size_t j, (j < slot_count && (start <= j || j < return)) ==> _old(slots[j]) != 0))
{
  size_t slot = start;
  bool wrapped = false;
  (void)wrapped; /* read by the invariants only */
  while (slots[slot] != 0U)
    _invariant(slots._length == slot_count && slot < slot_count && start < slot_count)
    _invariant(_forall(size_t j, j < slot_count ==> slots[j] == _old(slots[j])))
    _invariant(!wrapped ==> (start <= slot && _forall(size_t j, (start <= j && j < slot) ==> slots[j] != 0)))
    _invariant(wrapped ==> _forall(size_t j, (j < slot_count && (start <= j || j < slot)) ==> slots[j] != 0))
  {
    if (slot_count - slot == 1U) {
      wrapped = true;
      slot = 0U;
    } else {
      slot = slot + 1U;
    }
  }
  slots[slot] = entry;
  return slot;
}

#endif
