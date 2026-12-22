module Utf16

module S = FStar.Seq
type bytes = S.seq FStar.UInt8.t
let byte (s:bytes) (i:nat) = if i < S.length s then FStar.UInt8.v (S.index s i) else 256
let cont (b:int) = b >= 128 && b <= 191

// A missing byte has value 256 and cannot be a continuation.
let width (s:bytes) (i:nat) =
  let a = byte s i in
  let b = byte s (i+1) in
  if a < 128 then 1
  else if not (cont b) then 0
  else if a >= 194 && a <= 223 then 2
  else if not (cont (byte s (i+2))) then 0
  else if a >= 224 && a <= 239 && (a <> 224 || b >= 160) && (a <> 237 || b <= 159) then 3
  else if a >= 240 && a <= 244 && (a <> 240 || b >= 144) && (a <> 244 || b <= 143) && cont (byte s (i+3)) then 4
  else 0

let rec count (s:bytes) (i acc:nat) : Tot nat (decreases (if i < S.length s then S.length s - i else 0)) =
  if i >= S.length s then acc
  else let w = width s i in
       if w = 0 then 0 else count s (i+w) (acc + (if w = 4 then 2 else 1))

// Well-formed UTF-8 from byte i on: every character from i has a nonzero width.
let rec valid (s:bytes) (i:nat) : Tot bool (decreases (if i < S.length s then S.length s - i else 0)) =
  if i >= S.length s then true
  else let w = width s i in
       if w = 0 then false else valid s (i+w)
