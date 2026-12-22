#ifndef FEMU_FS_LISTING_ORDER_H
#define FEMU_FS_LISTING_ORDER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* Count separators before parsing the fields. Empty clauses count toward the allocation even though the parser rejects them. */
_include_pulse(FsListingOrder,
  let rec commas (s: Seq.seq FStar.UInt8.t) (n: nat) : Tot nat (decreases n) =
    if n = 0 || n > Seq.length s then 0
    else commas s (n - 1) + (if Seq.index s (n - 1) = 44uy then 1 else 0)
);

static inline size_t femu_fs_listing_order_slots(_array const uint8_t *text, size_t n, size_t limit)
  _requires(n <= text._length)
  _ensures(return <= limit)
  _ensures((_Bool)_inline_pulse(
    let commas = FsListingOrder.commas (reveal val_text) (SizeT.v $(n)) in
    SizeT.v $(return) == (if commas >= SizeT.v $(limit) then 0 else commas + 1)))
{
  size_t commas = 0U;
  size_t i = 0U;
  while (i < n)
    _invariant(commas <= i && i <= n && n <= text._length)
    _invariant((_Bool)_inline_pulse(SizeT.v $(commas) == FsListingOrder.commas (reveal val_text) (SizeT.v $(i))))
    _decreases(n - i)
  {
    if (text[i] == ',') commas++;
    i++;
  }
  return commas >= limit ? 0U : commas + 1U;
}

/* Strict requests always record the diagnostic. In the emulator, gRPC records foreign tokens and REST records the other input errors. */
static inline bool femu_fs_listing_record_error(bool strict, bool grpc, bool rest, bool foreign)
  _ensures(return == (strict || (foreign && grpc) || (!foreign && rest)))
{
  if (strict) return true;
  return foreign ? grpc : rest;
}

#endif
