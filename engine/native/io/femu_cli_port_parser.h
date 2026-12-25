#ifndef FEMU_CLI_PORT_PARSER_H
#define FEMU_CLI_PORT_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

/* A u16 prefix and one decimal digit fit in 32 bits. Reserve UINT32_MAX for non-digits. */
static inline uint32_t femu_cli_port_step(uint32_t prefix, uint8_t byte)
  _requires(prefix <= 65535)
  _ensures((byte < 48 || byte > 57) ==> return == 4294967295U)
  _ensures((byte >= 48 && byte <= 57) ==> return == prefix * 10 + byte - 48)
{
  if (byte < 48U || byte > 57U) return UINT32_MAX;
  return prefix * 10U + ((uint32_t)byte - 48U);
}

/* The decimal value of the digits `s[i..j)`, and whether they are all digits. */
_include_pulse(FemuCliPort,
  let is_digit (b: UInt8.t) = 48 <= UInt8.v b && UInt8.v b <= 57
  (* Where the digits start: after one leading plus sign. *)
  let start (s: Seq.seq UInt8.t) : nat = if Seq.length s > 0 && UInt8.v (Seq.index s 0) = 43 then 1 else 0
  (* 1 when the bytes from i up to j are all digits, else 0; the name of the boolean type is a C macro here. *)
  let rec digits (s: Seq.seq UInt8.t) (i: nat) (j: nat) : Tot int (decreases j) =
    if j <= i then 1 else if j > Seq.length s then 0 else if digits s i (j - 1) = 1 && is_digit (Seq.index s (j - 1)) then 1 else 0
  let rec dec (s: Seq.seq UInt8.t) (i: nat) (j: nat) : Tot int (decreases j) =
    if j <= i || j > Seq.length s then 0 else 10 * dec s i (j - 1) + (UInt8.v (Seq.index s (j - 1)) - 48)
  let rec digits_at (s: Seq.seq UInt8.t) (i: nat) (j: nat{j <= Seq.length s}) (k: nat)
    : Lemma (requires digits s i j = 1 /\ i <= k /\ k < j) (ensures is_digit (Seq.index s k)) (decreases j) =
    if k = j - 1 then () else digits_at s i (j - 1) k
  let rec dec_nonneg (s: Seq.seq UInt8.t) (i: nat) (j: nat{j <= Seq.length s})
    : Lemma (requires digits s i j = 1) (ensures dec s i j >= 0) (decreases j) =
    if j <= i then () else dec_nonneg s i (j - 1)
  let rec dec_mono (s: Seq.seq UInt8.t) (i: nat) (k: nat) (j: nat{j <= Seq.length s})
    : Lemma (requires digits s i j = 1 /\ i <= k /\ k <= j) (ensures 0 <= dec s i k /\ dec s i k <= dec s i j) (decreases j) =
    if j <= i then () else if k = j then dec_nonneg s i j else (dec_mono s i k (j - 1); dec_nonneg s i (j - 1))
  (* Stopping at a byte that is not a digit, or at a prefix over the limit, decides the whole text. *)
  let stop_digit (s: Seq.seq UInt8.t) (i: nat) (k: nat) (j: nat{j <= Seq.length s})
    : Lemma (requires i <= k /\ k < j /\ not (is_digit (Seq.index s k))) (ensures digits s i j = 0) =
    if digits s i j = 1 then digits_at s i j k else ()
  let stop_big (s: Seq.seq UInt8.t) (i: nat) (k: nat) (j: nat{j <= Seq.length s})
    : Lemma (requires i <= k /\ k <= j /\ dec s i k > 65535) (ensures digits s i j = 0 \/ dec s i j > 65535) =
    if digits s i j = 1 then dec_mono s i k j else ()
); /* (the `;` ends the block for scripts/check-proved-c.py) */

/* Rust u16 accepts a single leading plus and arbitrarily many leading zeroes: `text[0..len)` is `+`? then at least one
 * digit, at most 65535. `*out` changes only on success. */
static inline bool femu_cli_port_bytes(_array const uint8_t *text, size_t len, uint16_t *out)
  _requires(text._length == len)
  _ensures(!return ==> *out == _old(*out))
  _ensures(return == (_Bool)_inline_pulse(
      (let st = FemuCliPort.start (reveal val_text) in
       st < SizeT.v $(len) && FemuCliPort.digits (reveal val_text) st (SizeT.v $(len)) = 1 && FemuCliPort.dec (reveal val_text) st (SizeT.v $(len)) <= 65535)))
  _ensures(return ==> (_specint)*out == (_specint)_inline_pulse(
      FemuCliPort.dec (reveal val_text) (FemuCliPort.start (reveal val_text)) (SizeT.v $(len))))
{
  size_t st = 0U;
  if (len > 0U && text[0] == 43U) st = 1U;
  if (st >= len) return false;
  uint32_t value = 0U;
  size_t k = st;
  while (k < len)
    _invariant(text._length == len && st <= k && k <= len && value <= 65535 && *out == _old(*out))
    _invariant(st == (len > 0 && text[0] == 43 ? 1 : 0))
    _invariant((_Bool)_inline_pulse(FemuCliPort.digits (reveal val_text) (SizeT.v $(st)) (SizeT.v $(k)) = 1))
    _invariant((_specint)value == (_specint)_inline_pulse(FemuCliPort.dec (reveal val_text) (SizeT.v $(st)) (SizeT.v $(k))))
    _decreases(len - k)
  {
    uint32_t next = femu_cli_port_step(value, text[k]);
    if (next == 4294967295U) {
      _ghost_stmt(FemuCliPort.stop_digit (reveal val_text) (SizeT.v $(st)) (SizeT.v $(k)) (SizeT.v $(len)));
      return false;
    }
    if (next > 65535U) {
      _ghost_stmt(FemuCliPort.stop_big (reveal val_text) (SizeT.v $(st)) (SizeT.v $(k) + 1) (SizeT.v $(len)));
      return false;
    }
    value = next;
    k = k + 1U;
  }
  *out = (uint16_t)value;
  return true;
}

#ifndef C2PULSE
#include <string.h>
/* Glue: the C string's length for the proved femu_cli_port_bytes. */
static inline bool femu_cli_parse_port(const char *text, uint16_t *out) {
  return femu_cli_port_bytes((const uint8_t *)text, strlen(text), out);
}
#endif

#endif
