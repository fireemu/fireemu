#ifndef FEMU_FS_LANGUAGE_TAG_H
#define FEMU_FS_LANGUAGE_TAG_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The shape of a pipeline language_code (femu_fs_pipeline.c): a primary subtag of 2 or 3 letters, then subtags of 1 to 8
 * letters or digits, separated by hyphens. */

_include_pulse(FemuFsLanguageTag,
  let code (s: Seq.seq FStar.UInt8.t) (i: nat) : nat = if i < Seq.length s then FStar.UInt8.v (Seq.index s i) else 0

  let rec run (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 then 0 else if code s (i - 1) = 45 then 0 else run s (i - 1) + 1

  let rec later (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 then 0 else if code s (i - 1) = 45 then 1 else later s (i - 1)

  let sub_ok (is_later n: nat) : nat =
    if is_later = 0 then (if n = 2 || n = 3 then 1 else 0) else (if n >= 1 && n <= 8 then 1 else 0)

  let char_ok (is_later c: nat) : nat =
    if (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (is_later = 1 && c >= 48 && c <= 57) then 1 else 0

  let rec ok (s: Seq.seq FStar.UInt8.t) (i: nat) : Tot nat (decreases i) =
    if i = 0 then 1
    else if ok s (i - 1) = 0 then 0
    else if code s (i - 1) = 45 then sub_ok (later s (i - 1)) (run s (i - 1))
    else char_ok (later s (i - 1)) (code s (i - 1))

  let step (s: Seq.seq FStar.UInt8.t) (i: nat)
    : Lemma (requires i < Seq.length s)
            (ensures run s (i + 1) == (if code s i = 45 then 0 else run s i + 1)
                     /\ later s (i + 1) == (if code s i = 45 then 1 else later s i)
                     /\ ok s (i + 1) == (if ok s i = 0 then 0 else if code s i = 45 then sub_ok (later s i) (run s i)
                                         else char_ok (later s i) (code s i))) = ()
)

#define FEMU_FS_LANG_RUN(s, i) ((_specint)_inline_pulse(FemuFsLanguageTag.run (reveal val_##s) $((_specint)(i))))
#define FEMU_FS_LANG_LATER(s, i) ((_specint)_inline_pulse(FemuFsLanguageTag.later (reveal val_##s) $((_specint)(i))))
#define FEMU_FS_LANG_OK(s, i) ((_specint)_inline_pulse(FemuFsLanguageTag.ok (reveal val_##s) $((_specint)(i))))

/* Every closed subtag and every character is fine, and the last subtag has a length its place allows. */
static inline bool femu_fs_language_tag_ok(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == (FEMU_FS_LANG_OK(s, len) == 1 &&
                      ((FEMU_FS_LANG_LATER(s, len) == 0 && FEMU_FS_LANG_RUN(s, len) >= 2 && FEMU_FS_LANG_RUN(s, len) <= 3) ||
                       (FEMU_FS_LANG_LATER(s, len) == 1 && FEMU_FS_LANG_RUN(s, len) >= 1 && FEMU_FS_LANG_RUN(s, len) <= 8))))
{
  size_t run = 0U;
  bool later = false;
  bool ok = true;
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length && run <= i)
    _invariant((_specint)run == FEMU_FS_LANG_RUN(s, i))
    _invariant(FEMU_FS_LANG_LATER(s, i) == (later ? 1 : 0))
    _invariant(FEMU_FS_LANG_OK(s, i) == (ok ? 1 : 0))
    _decreases(len - i)
  {
    _ghost_stmt(FemuFsLanguageTag.step (reveal val_s) (SizeT.v $(i)));
    uint8_t c = s[i];
    bool dash = c == 45U;
    bool sub = later ? (run >= 1U && run <= 8U) : (run == 2U || run == 3U);
    bool chr = (c >= 97U && c <= 122U) || (c >= 65U && c <= 90U) || (later && c >= 48U && c <= 57U);
    ok = ok && (dash ? sub : chr);
    run = dash ? 0U : run + 1U;
    later = later || dash;
    i++;
  }
  return ok && (later ? (run >= 1U && run <= 8U) : (run == 2U || run == 3U));
}

#endif
