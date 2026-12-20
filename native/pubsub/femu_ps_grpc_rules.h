#ifndef FEMU_PS_GRPC_RULES_H
#define FEMU_PS_GRPC_RULES_H
/* Pub/Sub gRPC decisions (femu_ps_grpc.c, femu_ps_port.c): service and method routing on the path bytes, status
 * choices, size limits and the shapes a request must have, proved with C-with-PAL (scripts/verify-pal.sh). */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

_include_pulse(PsGrpc,
  module S = FStar.Seq
  let at (s: S.seq FStar.UInt8.t) (i: int) : int = if 0 <= i && i < S.length s then FStar.UInt8.v (S.index s i) else 256
  let pub (s: S.seq FStar.UInt8.t) = at s 0 = 47 && at s 1 = 103 && at s 2 = 111 && at s 3 = 111 && at s 4 = 103 && at s 5 = 108 && at s 6 = 101 && at s 7 = 46 && at s 8 = 112 && at s 9 = 117 && at s 10 = 98 && at s 11 = 115 && at s 12 = 117 && at s 13 = 98 && at s 14 = 46 && at s 15 = 118 && at s 16 = 49 && at s 17 = 46 && at s 18 = 80 && at s 19 = 117 && at s 20 = 98 && at s 21 = 108 && at s 22 = 105 && at s 23 = 115 && at s 24 = 104 && at s 25 = 101 && at s 26 = 114 && at s 27 = 47
  let sub (s: S.seq FStar.UInt8.t) = at s 0 = 47 && at s 1 = 103 && at s 2 = 111 && at s 3 = 111 && at s 4 = 103 && at s 5 = 108 && at s 6 = 101 && at s 7 = 46 && at s 8 = 112 && at s 9 = 117 && at s 10 = 98 && at s 11 = 115 && at s 12 = 117 && at s 13 = 98 && at s 14 = 46 && at s 15 = 118 && at s 16 = 49 && at s 17 = 46 && at s 18 = 83 && at s 19 = 117 && at s 20 = 98 && at s 21 = 115 && at s 22 = 99 && at s 23 = 114 && at s 24 = 105 && at s 25 = 98 && at s 26 = 101 && at s 27 = 114 && at s 28 = 47
  let service (s: S.seq FStar.UInt8.t) (n: int) : int = if n >= 28 && pub s then 1 else if n >= 29 && sub s then 2 else 0
  let name0 (s: S.seq FStar.UInt8.t) (n: int) = n = 39 && at s 28 = 67 && at s 29 = 114 && at s 30 = 101 && at s 31 = 97 && at s 32 = 116 && at s 33 = 101 && at s 34 = 84 && at s 35 = 111 && at s 36 = 112 && at s 37 = 105 && at s 38 = 99
  let name1 (s: S.seq FStar.UInt8.t) (n: int) = n = 39 && at s 28 = 85 && at s 29 = 112 && at s 30 = 100 && at s 31 = 97 && at s 32 = 116 && at s 33 = 101 && at s 34 = 84 && at s 35 = 111 && at s 36 = 112 && at s 37 = 105 && at s 38 = 99
  let name2 (s: S.seq FStar.UInt8.t) (n: int) = n = 35 && at s 28 = 80 && at s 29 = 117 && at s 30 = 98 && at s 31 = 108 && at s 32 = 105 && at s 33 = 115 && at s 34 = 104
  let name3 (s: S.seq FStar.UInt8.t) (n: int) = n = 36 && at s 28 = 71 && at s 29 = 101 && at s 30 = 116 && at s 31 = 84 && at s 32 = 111 && at s 33 = 112 && at s 34 = 105 && at s 35 = 99
  let name4 (s: S.seq FStar.UInt8.t) (n: int) = n = 38 && at s 28 = 76 && at s 29 = 105 && at s 30 = 115 && at s 31 = 116 && at s 32 = 84 && at s 33 = 111 && at s 34 = 112 && at s 35 = 105 && at s 36 = 99 && at s 37 = 115
  let name5 (s: S.seq FStar.UInt8.t) (n: int) = n = 50 && at s 28 = 76 && at s 29 = 105 && at s 30 = 115 && at s 31 = 116 && at s 32 = 84 && at s 33 = 111 && at s 34 = 112 && at s 35 = 105 && at s 36 = 99 && at s 37 = 83 && at s 38 = 117 && at s 39 = 98 && at s 40 = 115 && at s 41 = 99 && at s 42 = 114 && at s 43 = 105 && at s 44 = 112 && at s 45 = 116 && at s 46 = 105 && at s 47 = 111 && at s 48 = 110 && at s 49 = 115
  let name6 (s: S.seq FStar.UInt8.t) (n: int) = n = 46 && at s 28 = 76 && at s 29 = 105 && at s 30 = 115 && at s 31 = 116 && at s 32 = 84 && at s 33 = 111 && at s 34 = 112 && at s 35 = 105 && at s 36 = 99 && at s 37 = 83 && at s 38 = 110 && at s 39 = 97 && at s 40 = 112 && at s 41 = 115 && at s 42 = 104 && at s 43 = 111 && at s 44 = 116 && at s 45 = 115
  let name7 (s: S.seq FStar.UInt8.t) (n: int) = n = 39 && at s 28 = 68 && at s 29 = 101 && at s 30 = 108 && at s 31 = 101 && at s 32 = 116 && at s 33 = 101 && at s 34 = 84 && at s 35 = 111 && at s 36 = 112 && at s 37 = 105 && at s 38 = 99
  let name8 (s: S.seq FStar.UInt8.t) (n: int) = n = 46 && at s 28 = 68 && at s 29 = 101 && at s 30 = 116 && at s 31 = 97 && at s 32 = 99 && at s 33 = 104 && at s 34 = 83 && at s 35 = 117 && at s 36 = 98 && at s 37 = 115 && at s 38 = 99 && at s 39 = 114 && at s 40 = 105 && at s 41 = 112 && at s 42 = 116 && at s 43 = 105 && at s 44 = 111 && at s 45 = 110
  let name9 (s: S.seq FStar.UInt8.t) (n: int) = n = 47 && at s 29 = 67 && at s 30 = 114 && at s 31 = 101 && at s 32 = 97 && at s 33 = 116 && at s 34 = 101 && at s 35 = 83 && at s 36 = 117 && at s 37 = 98 && at s 38 = 115 && at s 39 = 99 && at s 40 = 114 && at s 41 = 105 && at s 42 = 112 && at s 43 = 116 && at s 44 = 105 && at s 45 = 111 && at s 46 = 110
  let name10 (s: S.seq FStar.UInt8.t) (n: int) = n = 44 && at s 29 = 71 && at s 30 = 101 && at s 31 = 116 && at s 32 = 83 && at s 33 = 117 && at s 34 = 98 && at s 35 = 115 && at s 36 = 99 && at s 37 = 114 && at s 38 = 105 && at s 39 = 112 && at s 40 = 116 && at s 41 = 105 && at s 42 = 111 && at s 43 = 110
  let name11 (s: S.seq FStar.UInt8.t) (n: int) = n = 47 && at s 29 = 85 && at s 30 = 112 && at s 31 = 100 && at s 32 = 97 && at s 33 = 116 && at s 34 = 101 && at s 35 = 83 && at s 36 = 117 && at s 37 = 98 && at s 38 = 115 && at s 39 = 99 && at s 40 = 114 && at s 41 = 105 && at s 42 = 112 && at s 43 = 116 && at s 44 = 105 && at s 45 = 111 && at s 46 = 110
  let name12 (s: S.seq FStar.UInt8.t) (n: int) = n = 46 && at s 29 = 76 && at s 30 = 105 && at s 31 = 115 && at s 32 = 116 && at s 33 = 83 && at s 34 = 117 && at s 35 = 98 && at s 36 = 115 && at s 37 = 99 && at s 38 = 114 && at s 39 = 105 && at s 40 = 112 && at s 41 = 116 && at s 42 = 105 && at s 43 = 111 && at s 44 = 110 && at s 45 = 115
  let name13 (s: S.seq FStar.UInt8.t) (n: int) = n = 47 && at s 29 = 68 && at s 30 = 101 && at s 31 = 108 && at s 32 = 101 && at s 33 = 116 && at s 34 = 101 && at s 35 = 83 && at s 36 = 117 && at s 37 = 98 && at s 38 = 115 && at s 39 = 99 && at s 40 = 114 && at s 41 = 105 && at s 42 = 112 && at s 43 = 116 && at s 44 = 105 && at s 45 = 111 && at s 46 = 110
  let name14 (s: S.seq FStar.UInt8.t) (n: int) = n = 46 && at s 29 = 77 && at s 30 = 111 && at s 31 = 100 && at s 32 = 105 && at s 33 = 102 && at s 34 = 121 && at s 35 = 65 && at s 36 = 99 && at s 37 = 107 && at s 38 = 68 && at s 39 = 101 && at s 40 = 97 && at s 41 = 100 && at s 42 = 108 && at s 43 = 105 && at s 44 = 110 && at s 45 = 101
  let name15 (s: S.seq FStar.UInt8.t) (n: int) = n = 40 && at s 29 = 65 && at s 30 = 99 && at s 31 = 107 && at s 32 = 110 && at s 33 = 111 && at s 34 = 119 && at s 35 = 108 && at s 36 = 101 && at s 37 = 100 && at s 38 = 103 && at s 39 = 101
  let name16 (s: S.seq FStar.UInt8.t) (n: int) = n = 33 && at s 29 = 80 && at s 30 = 117 && at s 31 = 108 && at s 32 = 108
  let name17 (s: S.seq FStar.UInt8.t) (n: int) = n = 45 && at s 29 = 77 && at s 30 = 111 && at s 31 = 100 && at s 32 = 105 && at s 33 = 102 && at s 34 = 121 && at s 35 = 80 && at s 36 = 117 && at s 37 = 115 && at s 38 = 104 && at s 39 = 67 && at s 40 = 111 && at s 41 = 110 && at s 42 = 102 && at s 43 = 105 && at s 44 = 103
  let name18 (s: S.seq FStar.UInt8.t) (n: int) = n = 40 && at s 29 = 71 && at s 30 = 101 && at s 31 = 116 && at s 32 = 83 && at s 33 = 110 && at s 34 = 97 && at s 35 = 112 && at s 36 = 115 && at s 37 = 104 && at s 38 = 111 && at s 39 = 116
  let name19 (s: S.seq FStar.UInt8.t) (n: int) = n = 42 && at s 29 = 76 && at s 30 = 105 && at s 31 = 115 && at s 32 = 116 && at s 33 = 83 && at s 34 = 110 && at s 35 = 97 && at s 36 = 112 && at s 37 = 115 && at s 38 = 104 && at s 39 = 111 && at s 40 = 116 && at s 41 = 115
  let name20 (s: S.seq FStar.UInt8.t) (n: int) = n = 43 && at s 29 = 67 && at s 30 = 114 && at s 31 = 101 && at s 32 = 97 && at s 33 = 116 && at s 34 = 101 && at s 35 = 83 && at s 36 = 110 && at s 37 = 97 && at s 38 = 112 && at s 39 = 115 && at s 40 = 104 && at s 41 = 111 && at s 42 = 116
  let name21 (s: S.seq FStar.UInt8.t) (n: int) = n = 43 && at s 29 = 85 && at s 30 = 112 && at s 31 = 100 && at s 32 = 97 && at s 33 = 116 && at s 34 = 101 && at s 35 = 83 && at s 36 = 110 && at s 37 = 97 && at s 38 = 112 && at s 39 = 115 && at s 40 = 104 && at s 41 = 111 && at s 42 = 116
  let name22 (s: S.seq FStar.UInt8.t) (n: int) = n = 43 && at s 29 = 68 && at s 30 = 101 && at s 31 = 108 && at s 32 = 101 && at s 33 = 116 && at s 34 = 101 && at s 35 = 83 && at s 36 = 110 && at s 37 = 97 && at s 38 = 112 && at s 39 = 115 && at s 40 = 104 && at s 41 = 111 && at s 42 = 116
  let name23 (s: S.seq FStar.UInt8.t) (n: int) = n = 33 && at s 29 = 83 && at s 30 = 101 && at s 31 = 101 && at s 32 = 107
  let method_of (s: S.seq FStar.UInt8.t) (n: int) : int = let v = service s n in if v = 1 then (if name0 s n then 0 else if name1 s n then 1 else if name2 s n then 2 else if name3 s n then 3 else if name4 s n then 4 else if name5 s n then 5 else if name6 s n then 6 else if name7 s n then 7 else if name8 s n then 8 else 24) else if v = 2 then (if name9 s n then 9 else if name10 s n then 10 else if name11 s n then 11 else if name12 s n then 12 else if name13 s n then 13 else if name14 s n then 14 else if name15 s n then 15 else if name16 s n then 16 else if name17 s n then 17 else if name18 s n then 18 else if name19 s n then 19 else if name20 s n then 20 else if name21 s n then 21 else if name22 s n then 22 else if name23 s n then 23 else 24) else 24
  let tpath0 (s: S.seq FStar.UInt8.t) (n: int) = n = 6 && at s 0 = 108 && at s 1 = 97 && at s 2 = 98 && at s 3 = 101 && at s 4 = 108 && at s 5 = 115
  let tpath1 (s: S.seq FStar.UInt8.t) (n: int) = n = 12 && at s 0 = 107 && at s 1 = 109 && at s 2 = 115 && at s 3 = 95 && at s 4 = 107 && at s 5 = 101 && at s 6 = 121 && at s 7 = 95 && at s 8 = 110 && at s 9 = 97 && at s 10 = 109 && at s 11 = 101
  let tpath2 (s: S.seq FStar.UInt8.t) (n: int) = n = 22 && at s 0 = 109 && at s 1 = 101 && at s 2 = 115 && at s 3 = 115 && at s 4 = 97 && at s 5 = 103 && at s 6 = 101 && at s 7 = 95 && at s 8 = 115 && at s 9 = 116 && at s 10 = 111 && at s 11 = 114 && at s 12 = 97 && at s 13 = 103 && at s 14 = 101 && at s 15 = 95 && at s 16 = 112 && at s 17 = 111 && at s 18 = 108 && at s 19 = 105 && at s 20 = 99 && at s 21 = 121
  let tpath3 (s: S.seq FStar.UInt8.t) (n: int) = n = 50 && at s 0 = 109 && at s 1 = 101 && at s 2 = 115 && at s 3 = 115 && at s 4 = 97 && at s 5 = 103 && at s 6 = 101 && at s 7 = 95 && at s 8 = 115 && at s 9 = 116 && at s 10 = 111 && at s 11 = 114 && at s 12 = 97 && at s 13 = 103 && at s 14 = 101 && at s 15 = 95 && at s 16 = 112 && at s 17 = 111 && at s 18 = 108 && at s 19 = 105 && at s 20 = 99 && at s 21 = 121 && at s 22 = 46 && at s 23 = 97 && at s 24 = 108 && at s 25 = 108 && at s 26 = 111 && at s 27 = 119 && at s 28 = 101 && at s 29 = 100 && at s 30 = 95 && at s 31 = 112 && at s 32 = 101 && at s 33 = 114 && at s 34 = 115 && at s 35 = 105 && at s 36 = 115 && at s 37 = 116 && at s 38 = 101 && at s 39 = 110 && at s 40 = 99 && at s 41 = 101 && at s 42 = 95 && at s 43 = 114 && at s 44 = 101 && at s 45 = 103 && at s 46 = 105 && at s 47 = 111 && at s 48 = 110 && at s 49 = 115
  let tpath4 (s: S.seq FStar.UInt8.t) (n: int) = n = 41 && at s 0 = 109 && at s 1 = 101 && at s 2 = 115 && at s 3 = 115 && at s 4 = 97 && at s 5 = 103 && at s 6 = 101 && at s 7 = 95 && at s 8 = 115 && at s 9 = 116 && at s 10 = 111 && at s 11 = 114 && at s 12 = 97 && at s 13 = 103 && at s 14 = 101 && at s 15 = 95 && at s 16 = 112 && at s 17 = 111 && at s 18 = 108 && at s 19 = 105 && at s 20 = 99 && at s 21 = 121 && at s 22 = 46 && at s 23 = 101 && at s 24 = 110 && at s 25 = 102 && at s 26 = 111 && at s 27 = 114 && at s 28 = 99 && at s 29 = 101 && at s 30 = 95 && at s 31 = 105 && at s 32 = 110 && at s 33 = 95 && at s 34 = 116 && at s 35 = 114 && at s 36 = 97 && at s 37 = 110 && at s 38 = 115 && at s 39 = 105 && at s 40 = 116
  let tpath (s: S.seq FStar.UInt8.t) (n: int) = tpath0 s n || tpath1 s n || tpath2 s n || tpath3 s n || tpath4 s n
)

/* The service a path names: 1 Publisher (`/google.pubsub.v1.Publisher/...`), 2 Subscriber (`/google.pubsub.v1.Subscriber/...`), 0 neither. */
static inline uint32_t femu_ps_grpc_service_of(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) == PsGrpc.service (reveal val_s) (SizeT.v $(n))))
{
  if (n < 28U) return 0U;
  if (s[0] != 47U) return 0U;
  if (s[1] != 103U) return 0U;
  if (s[2] != 111U) return 0U;
  if (s[3] != 111U) return 0U;
  if (s[4] != 103U) return 0U;
  if (s[5] != 108U) return 0U;
  if (s[6] != 101U) return 0U;
  if (s[7] != 46U) return 0U;
  if (s[8] != 112U) return 0U;
  if (s[9] != 117U) return 0U;
  if (s[10] != 98U) return 0U;
  if (s[11] != 115U) return 0U;
  if (s[12] != 117U) return 0U;
  if (s[13] != 98U) return 0U;
  if (s[14] != 46U) return 0U;
  if (s[15] != 118U) return 0U;
  if (s[16] != 49U) return 0U;
  if (s[17] != 46U) return 0U;
  if (s[18] == 80U) {
    if (s[19] != 117U) return 0U;
    if (s[20] != 98U) return 0U;
    if (s[21] != 108U) return 0U;
    if (s[22] != 105U) return 0U;
    if (s[23] != 115U) return 0U;
    if (s[24] != 104U) return 0U;
    if (s[25] != 101U) return 0U;
    if (s[26] != 114U) return 0U;
    if (s[27] != 47U) return 0U;
    return 1U;
  }
  if (n < 29U) return 0U;
  if (s[18] != 83U) return 0U;
  if (s[19] != 117U) return 0U;
  if (s[20] != 98U) return 0U;
  if (s[21] != 115U) return 0U;
  if (s[22] != 99U) return 0U;
  if (s[23] != 114U) return 0U;
  if (s[24] != 105U) return 0U;
  if (s[25] != 98U) return 0U;
  if (s[26] != 101U) return 0U;
  if (s[27] != 114U) return 0U;
  if (s[28] != 47U) return 0U;
  return 2U;
}

/* Whether the path after the service prefix is `CreateTopic` (and nothing more). */
static inline bool femu_ps_grpc_name0(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name0 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 39U) return false;
  if (s[28] != 67U) return false;
  if (s[29] != 114U) return false;
  if (s[30] != 101U) return false;
  if (s[31] != 97U) return false;
  if (s[32] != 116U) return false;
  if (s[33] != 101U) return false;
  if (s[34] != 84U) return false;
  if (s[35] != 111U) return false;
  if (s[36] != 112U) return false;
  if (s[37] != 105U) return false;
  if (s[38] != 99U) return false;
  return true;
}

/* Whether the path after the service prefix is `UpdateTopic` (and nothing more). */
static inline bool femu_ps_grpc_name1(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name1 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 39U) return false;
  if (s[28] != 85U) return false;
  if (s[29] != 112U) return false;
  if (s[30] != 100U) return false;
  if (s[31] != 97U) return false;
  if (s[32] != 116U) return false;
  if (s[33] != 101U) return false;
  if (s[34] != 84U) return false;
  if (s[35] != 111U) return false;
  if (s[36] != 112U) return false;
  if (s[37] != 105U) return false;
  if (s[38] != 99U) return false;
  return true;
}

/* Whether the path after the service prefix is `Publish` (and nothing more). */
static inline bool femu_ps_grpc_name2(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name2 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 35U) return false;
  if (s[28] != 80U) return false;
  if (s[29] != 117U) return false;
  if (s[30] != 98U) return false;
  if (s[31] != 108U) return false;
  if (s[32] != 105U) return false;
  if (s[33] != 115U) return false;
  if (s[34] != 104U) return false;
  return true;
}

/* Whether the path after the service prefix is `GetTopic` (and nothing more). */
static inline bool femu_ps_grpc_name3(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name3 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 36U) return false;
  if (s[28] != 71U) return false;
  if (s[29] != 101U) return false;
  if (s[30] != 116U) return false;
  if (s[31] != 84U) return false;
  if (s[32] != 111U) return false;
  if (s[33] != 112U) return false;
  if (s[34] != 105U) return false;
  if (s[35] != 99U) return false;
  return true;
}

/* Whether the path after the service prefix is `ListTopics` (and nothing more). */
static inline bool femu_ps_grpc_name4(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name4 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 38U) return false;
  if (s[28] != 76U) return false;
  if (s[29] != 105U) return false;
  if (s[30] != 115U) return false;
  if (s[31] != 116U) return false;
  if (s[32] != 84U) return false;
  if (s[33] != 111U) return false;
  if (s[34] != 112U) return false;
  if (s[35] != 105U) return false;
  if (s[36] != 99U) return false;
  if (s[37] != 115U) return false;
  return true;
}

/* Whether the path after the service prefix is `ListTopicSubscriptions` (and nothing more). */
static inline bool femu_ps_grpc_name5(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name5 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 50U) return false;
  if (s[28] != 76U) return false;
  if (s[29] != 105U) return false;
  if (s[30] != 115U) return false;
  if (s[31] != 116U) return false;
  if (s[32] != 84U) return false;
  if (s[33] != 111U) return false;
  if (s[34] != 112U) return false;
  if (s[35] != 105U) return false;
  if (s[36] != 99U) return false;
  if (s[37] != 83U) return false;
  if (s[38] != 117U) return false;
  if (s[39] != 98U) return false;
  if (s[40] != 115U) return false;
  if (s[41] != 99U) return false;
  if (s[42] != 114U) return false;
  if (s[43] != 105U) return false;
  if (s[44] != 112U) return false;
  if (s[45] != 116U) return false;
  if (s[46] != 105U) return false;
  if (s[47] != 111U) return false;
  if (s[48] != 110U) return false;
  if (s[49] != 115U) return false;
  return true;
}

/* Whether the path after the service prefix is `ListTopicSnapshots` (and nothing more). */
static inline bool femu_ps_grpc_name6(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name6 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 46U) return false;
  if (s[28] != 76U) return false;
  if (s[29] != 105U) return false;
  if (s[30] != 115U) return false;
  if (s[31] != 116U) return false;
  if (s[32] != 84U) return false;
  if (s[33] != 111U) return false;
  if (s[34] != 112U) return false;
  if (s[35] != 105U) return false;
  if (s[36] != 99U) return false;
  if (s[37] != 83U) return false;
  if (s[38] != 110U) return false;
  if (s[39] != 97U) return false;
  if (s[40] != 112U) return false;
  if (s[41] != 115U) return false;
  if (s[42] != 104U) return false;
  if (s[43] != 111U) return false;
  if (s[44] != 116U) return false;
  if (s[45] != 115U) return false;
  return true;
}

/* Whether the path after the service prefix is `DeleteTopic` (and nothing more). */
static inline bool femu_ps_grpc_name7(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name7 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 39U) return false;
  if (s[28] != 68U) return false;
  if (s[29] != 101U) return false;
  if (s[30] != 108U) return false;
  if (s[31] != 101U) return false;
  if (s[32] != 116U) return false;
  if (s[33] != 101U) return false;
  if (s[34] != 84U) return false;
  if (s[35] != 111U) return false;
  if (s[36] != 112U) return false;
  if (s[37] != 105U) return false;
  if (s[38] != 99U) return false;
  return true;
}

/* Whether the path after the service prefix is `DetachSubscription` (and nothing more). */
static inline bool femu_ps_grpc_name8(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name8 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 46U) return false;
  if (s[28] != 68U) return false;
  if (s[29] != 101U) return false;
  if (s[30] != 116U) return false;
  if (s[31] != 97U) return false;
  if (s[32] != 99U) return false;
  if (s[33] != 104U) return false;
  if (s[34] != 83U) return false;
  if (s[35] != 117U) return false;
  if (s[36] != 98U) return false;
  if (s[37] != 115U) return false;
  if (s[38] != 99U) return false;
  if (s[39] != 114U) return false;
  if (s[40] != 105U) return false;
  if (s[41] != 112U) return false;
  if (s[42] != 116U) return false;
  if (s[43] != 105U) return false;
  if (s[44] != 111U) return false;
  if (s[45] != 110U) return false;
  return true;
}

/* Whether the path after the service prefix is `CreateSubscription` (and nothing more). */
static inline bool femu_ps_grpc_name9(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name9 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 47U) return false;
  if (s[29] != 67U) return false;
  if (s[30] != 114U) return false;
  if (s[31] != 101U) return false;
  if (s[32] != 97U) return false;
  if (s[33] != 116U) return false;
  if (s[34] != 101U) return false;
  if (s[35] != 83U) return false;
  if (s[36] != 117U) return false;
  if (s[37] != 98U) return false;
  if (s[38] != 115U) return false;
  if (s[39] != 99U) return false;
  if (s[40] != 114U) return false;
  if (s[41] != 105U) return false;
  if (s[42] != 112U) return false;
  if (s[43] != 116U) return false;
  if (s[44] != 105U) return false;
  if (s[45] != 111U) return false;
  if (s[46] != 110U) return false;
  return true;
}

/* Whether the path after the service prefix is `GetSubscription` (and nothing more). */
static inline bool femu_ps_grpc_name10(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name10 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 44U) return false;
  if (s[29] != 71U) return false;
  if (s[30] != 101U) return false;
  if (s[31] != 116U) return false;
  if (s[32] != 83U) return false;
  if (s[33] != 117U) return false;
  if (s[34] != 98U) return false;
  if (s[35] != 115U) return false;
  if (s[36] != 99U) return false;
  if (s[37] != 114U) return false;
  if (s[38] != 105U) return false;
  if (s[39] != 112U) return false;
  if (s[40] != 116U) return false;
  if (s[41] != 105U) return false;
  if (s[42] != 111U) return false;
  if (s[43] != 110U) return false;
  return true;
}

/* Whether the path after the service prefix is `UpdateSubscription` (and nothing more). */
static inline bool femu_ps_grpc_name11(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name11 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 47U) return false;
  if (s[29] != 85U) return false;
  if (s[30] != 112U) return false;
  if (s[31] != 100U) return false;
  if (s[32] != 97U) return false;
  if (s[33] != 116U) return false;
  if (s[34] != 101U) return false;
  if (s[35] != 83U) return false;
  if (s[36] != 117U) return false;
  if (s[37] != 98U) return false;
  if (s[38] != 115U) return false;
  if (s[39] != 99U) return false;
  if (s[40] != 114U) return false;
  if (s[41] != 105U) return false;
  if (s[42] != 112U) return false;
  if (s[43] != 116U) return false;
  if (s[44] != 105U) return false;
  if (s[45] != 111U) return false;
  if (s[46] != 110U) return false;
  return true;
}

/* Whether the path after the service prefix is `ListSubscriptions` (and nothing more). */
static inline bool femu_ps_grpc_name12(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name12 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 46U) return false;
  if (s[29] != 76U) return false;
  if (s[30] != 105U) return false;
  if (s[31] != 115U) return false;
  if (s[32] != 116U) return false;
  if (s[33] != 83U) return false;
  if (s[34] != 117U) return false;
  if (s[35] != 98U) return false;
  if (s[36] != 115U) return false;
  if (s[37] != 99U) return false;
  if (s[38] != 114U) return false;
  if (s[39] != 105U) return false;
  if (s[40] != 112U) return false;
  if (s[41] != 116U) return false;
  if (s[42] != 105U) return false;
  if (s[43] != 111U) return false;
  if (s[44] != 110U) return false;
  if (s[45] != 115U) return false;
  return true;
}

/* Whether the path after the service prefix is `DeleteSubscription` (and nothing more). */
static inline bool femu_ps_grpc_name13(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name13 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 47U) return false;
  if (s[29] != 68U) return false;
  if (s[30] != 101U) return false;
  if (s[31] != 108U) return false;
  if (s[32] != 101U) return false;
  if (s[33] != 116U) return false;
  if (s[34] != 101U) return false;
  if (s[35] != 83U) return false;
  if (s[36] != 117U) return false;
  if (s[37] != 98U) return false;
  if (s[38] != 115U) return false;
  if (s[39] != 99U) return false;
  if (s[40] != 114U) return false;
  if (s[41] != 105U) return false;
  if (s[42] != 112U) return false;
  if (s[43] != 116U) return false;
  if (s[44] != 105U) return false;
  if (s[45] != 111U) return false;
  if (s[46] != 110U) return false;
  return true;
}

/* Whether the path after the service prefix is `ModifyAckDeadline` (and nothing more). */
static inline bool femu_ps_grpc_name14(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name14 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 46U) return false;
  if (s[29] != 77U) return false;
  if (s[30] != 111U) return false;
  if (s[31] != 100U) return false;
  if (s[32] != 105U) return false;
  if (s[33] != 102U) return false;
  if (s[34] != 121U) return false;
  if (s[35] != 65U) return false;
  if (s[36] != 99U) return false;
  if (s[37] != 107U) return false;
  if (s[38] != 68U) return false;
  if (s[39] != 101U) return false;
  if (s[40] != 97U) return false;
  if (s[41] != 100U) return false;
  if (s[42] != 108U) return false;
  if (s[43] != 105U) return false;
  if (s[44] != 110U) return false;
  if (s[45] != 101U) return false;
  return true;
}

/* Whether the path after the service prefix is `Acknowledge` (and nothing more). */
static inline bool femu_ps_grpc_name15(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name15 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 40U) return false;
  if (s[29] != 65U) return false;
  if (s[30] != 99U) return false;
  if (s[31] != 107U) return false;
  if (s[32] != 110U) return false;
  if (s[33] != 111U) return false;
  if (s[34] != 119U) return false;
  if (s[35] != 108U) return false;
  if (s[36] != 101U) return false;
  if (s[37] != 100U) return false;
  if (s[38] != 103U) return false;
  if (s[39] != 101U) return false;
  return true;
}

/* Whether the path after the service prefix is `Pull` (and nothing more). */
static inline bool femu_ps_grpc_name16(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name16 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 33U) return false;
  if (s[29] != 80U) return false;
  if (s[30] != 117U) return false;
  if (s[31] != 108U) return false;
  if (s[32] != 108U) return false;
  return true;
}

/* Whether the path after the service prefix is `ModifyPushConfig` (and nothing more). */
static inline bool femu_ps_grpc_name17(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name17 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 45U) return false;
  if (s[29] != 77U) return false;
  if (s[30] != 111U) return false;
  if (s[31] != 100U) return false;
  if (s[32] != 105U) return false;
  if (s[33] != 102U) return false;
  if (s[34] != 121U) return false;
  if (s[35] != 80U) return false;
  if (s[36] != 117U) return false;
  if (s[37] != 115U) return false;
  if (s[38] != 104U) return false;
  if (s[39] != 67U) return false;
  if (s[40] != 111U) return false;
  if (s[41] != 110U) return false;
  if (s[42] != 102U) return false;
  if (s[43] != 105U) return false;
  if (s[44] != 103U) return false;
  return true;
}

/* Whether the path after the service prefix is `GetSnapshot` (and nothing more). */
static inline bool femu_ps_grpc_name18(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name18 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 40U) return false;
  if (s[29] != 71U) return false;
  if (s[30] != 101U) return false;
  if (s[31] != 116U) return false;
  if (s[32] != 83U) return false;
  if (s[33] != 110U) return false;
  if (s[34] != 97U) return false;
  if (s[35] != 112U) return false;
  if (s[36] != 115U) return false;
  if (s[37] != 104U) return false;
  if (s[38] != 111U) return false;
  if (s[39] != 116U) return false;
  return true;
}

/* Whether the path after the service prefix is `ListSnapshots` (and nothing more). */
static inline bool femu_ps_grpc_name19(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name19 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 42U) return false;
  if (s[29] != 76U) return false;
  if (s[30] != 105U) return false;
  if (s[31] != 115U) return false;
  if (s[32] != 116U) return false;
  if (s[33] != 83U) return false;
  if (s[34] != 110U) return false;
  if (s[35] != 97U) return false;
  if (s[36] != 112U) return false;
  if (s[37] != 115U) return false;
  if (s[38] != 104U) return false;
  if (s[39] != 111U) return false;
  if (s[40] != 116U) return false;
  if (s[41] != 115U) return false;
  return true;
}

/* Whether the path after the service prefix is `CreateSnapshot` (and nothing more). */
static inline bool femu_ps_grpc_name20(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name20 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 43U) return false;
  if (s[29] != 67U) return false;
  if (s[30] != 114U) return false;
  if (s[31] != 101U) return false;
  if (s[32] != 97U) return false;
  if (s[33] != 116U) return false;
  if (s[34] != 101U) return false;
  if (s[35] != 83U) return false;
  if (s[36] != 110U) return false;
  if (s[37] != 97U) return false;
  if (s[38] != 112U) return false;
  if (s[39] != 115U) return false;
  if (s[40] != 104U) return false;
  if (s[41] != 111U) return false;
  if (s[42] != 116U) return false;
  return true;
}

/* Whether the path after the service prefix is `UpdateSnapshot` (and nothing more). */
static inline bool femu_ps_grpc_name21(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name21 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 43U) return false;
  if (s[29] != 85U) return false;
  if (s[30] != 112U) return false;
  if (s[31] != 100U) return false;
  if (s[32] != 97U) return false;
  if (s[33] != 116U) return false;
  if (s[34] != 101U) return false;
  if (s[35] != 83U) return false;
  if (s[36] != 110U) return false;
  if (s[37] != 97U) return false;
  if (s[38] != 112U) return false;
  if (s[39] != 115U) return false;
  if (s[40] != 104U) return false;
  if (s[41] != 111U) return false;
  if (s[42] != 116U) return false;
  return true;
}

/* Whether the path after the service prefix is `DeleteSnapshot` (and nothing more). */
static inline bool femu_ps_grpc_name22(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name22 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 43U) return false;
  if (s[29] != 68U) return false;
  if (s[30] != 101U) return false;
  if (s[31] != 108U) return false;
  if (s[32] != 101U) return false;
  if (s[33] != 116U) return false;
  if (s[34] != 101U) return false;
  if (s[35] != 83U) return false;
  if (s[36] != 110U) return false;
  if (s[37] != 97U) return false;
  if (s[38] != 112U) return false;
  if (s[39] != 115U) return false;
  if (s[40] != 104U) return false;
  if (s[41] != 111U) return false;
  if (s[42] != 116U) return false;
  return true;
}

/* Whether the path after the service prefix is `Seek` (and nothing more). */
static inline bool femu_ps_grpc_name23(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.name23 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 33U) return false;
  if (s[29] != 83U) return false;
  if (s[30] != 101U) return false;
  if (s[31] != 101U) return false;
  if (s[32] != 107U) return false;
  return true;
}

/* The unary method a path names, as its index in the dispatch table (0 CreateTopic .. 8 DetachSubscription on the
 * Publisher, 9 CreateSubscription .. 23 Seek on the Subscriber), or 24 when it names none: the whole path must
 * match. */
static inline uint32_t femu_ps_grpc_method_of(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse(UInt32.v $(return) == PsGrpc.method_of (reveal val_s) (SizeT.v $(n))))
  _ensures(return <= 24)
{
  uint32_t service = femu_ps_grpc_service_of(s, n);
  if (service == 1U) {
    if (femu_ps_grpc_name0(s, n)) return 0U;
    if (femu_ps_grpc_name1(s, n)) return 1U;
    if (femu_ps_grpc_name2(s, n)) return 2U;
    if (femu_ps_grpc_name3(s, n)) return 3U;
    if (femu_ps_grpc_name4(s, n)) return 4U;
    if (femu_ps_grpc_name5(s, n)) return 5U;
    if (femu_ps_grpc_name6(s, n)) return 6U;
    if (femu_ps_grpc_name7(s, n)) return 7U;
    if (femu_ps_grpc_name8(s, n)) return 8U;
    return 24U;
  }
  if (service == 2U) {
    if (femu_ps_grpc_name9(s, n)) return 9U;
    if (femu_ps_grpc_name10(s, n)) return 10U;
    if (femu_ps_grpc_name11(s, n)) return 11U;
    if (femu_ps_grpc_name12(s, n)) return 12U;
    if (femu_ps_grpc_name13(s, n)) return 13U;
    if (femu_ps_grpc_name14(s, n)) return 14U;
    if (femu_ps_grpc_name15(s, n)) return 15U;
    if (femu_ps_grpc_name16(s, n)) return 16U;
    if (femu_ps_grpc_name17(s, n)) return 17U;
    if (femu_ps_grpc_name18(s, n)) return 18U;
    if (femu_ps_grpc_name19(s, n)) return 19U;
    if (femu_ps_grpc_name20(s, n)) return 20U;
    if (femu_ps_grpc_name21(s, n)) return 21U;
    if (femu_ps_grpc_name22(s, n)) return 22U;
    if (femu_ps_grpc_name23(s, n)) return 23U;
    return 24U;
  }
  return 24U;
}

/* Whether a mask path is `labels`. */
static inline bool femu_ps_grpc_topic_path0(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.tpath0 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 6U) return false;
  if (s[0] != 108U) return false;
  if (s[1] != 97U) return false;
  if (s[2] != 98U) return false;
  if (s[3] != 101U) return false;
  if (s[4] != 108U) return false;
  if (s[5] != 115U) return false;
  return true;
}

/* Whether a mask path is `kms_key_name`. */
static inline bool femu_ps_grpc_topic_path1(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.tpath1 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 12U) return false;
  if (s[0] != 107U) return false;
  if (s[1] != 109U) return false;
  if (s[2] != 115U) return false;
  if (s[3] != 95U) return false;
  if (s[4] != 107U) return false;
  if (s[5] != 101U) return false;
  if (s[6] != 121U) return false;
  if (s[7] != 95U) return false;
  if (s[8] != 110U) return false;
  if (s[9] != 97U) return false;
  if (s[10] != 109U) return false;
  if (s[11] != 101U) return false;
  return true;
}

/* Whether a mask path is `message_storage_policy`. */
static inline bool femu_ps_grpc_topic_path2(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.tpath2 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 22U) return false;
  if (s[0] != 109U) return false;
  if (s[1] != 101U) return false;
  if (s[2] != 115U) return false;
  if (s[3] != 115U) return false;
  if (s[4] != 97U) return false;
  if (s[5] != 103U) return false;
  if (s[6] != 101U) return false;
  if (s[7] != 95U) return false;
  if (s[8] != 115U) return false;
  if (s[9] != 116U) return false;
  if (s[10] != 111U) return false;
  if (s[11] != 114U) return false;
  if (s[12] != 97U) return false;
  if (s[13] != 103U) return false;
  if (s[14] != 101U) return false;
  if (s[15] != 95U) return false;
  if (s[16] != 112U) return false;
  if (s[17] != 111U) return false;
  if (s[18] != 108U) return false;
  if (s[19] != 105U) return false;
  if (s[20] != 99U) return false;
  if (s[21] != 121U) return false;
  return true;
}

/* Whether a mask path is `message_storage_policy.allowed_persistence_regions`. */
static inline bool femu_ps_grpc_topic_path3(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.tpath3 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 50U) return false;
  if (s[0] != 109U) return false;
  if (s[1] != 101U) return false;
  if (s[2] != 115U) return false;
  if (s[3] != 115U) return false;
  if (s[4] != 97U) return false;
  if (s[5] != 103U) return false;
  if (s[6] != 101U) return false;
  if (s[7] != 95U) return false;
  if (s[8] != 115U) return false;
  if (s[9] != 116U) return false;
  if (s[10] != 111U) return false;
  if (s[11] != 114U) return false;
  if (s[12] != 97U) return false;
  if (s[13] != 103U) return false;
  if (s[14] != 101U) return false;
  if (s[15] != 95U) return false;
  if (s[16] != 112U) return false;
  if (s[17] != 111U) return false;
  if (s[18] != 108U) return false;
  if (s[19] != 105U) return false;
  if (s[20] != 99U) return false;
  if (s[21] != 121U) return false;
  if (s[22] != 46U) return false;
  if (s[23] != 97U) return false;
  if (s[24] != 108U) return false;
  if (s[25] != 108U) return false;
  if (s[26] != 111U) return false;
  if (s[27] != 119U) return false;
  if (s[28] != 101U) return false;
  if (s[29] != 100U) return false;
  if (s[30] != 95U) return false;
  if (s[31] != 112U) return false;
  if (s[32] != 101U) return false;
  if (s[33] != 114U) return false;
  if (s[34] != 115U) return false;
  if (s[35] != 105U) return false;
  if (s[36] != 115U) return false;
  if (s[37] != 116U) return false;
  if (s[38] != 101U) return false;
  if (s[39] != 110U) return false;
  if (s[40] != 99U) return false;
  if (s[41] != 101U) return false;
  if (s[42] != 95U) return false;
  if (s[43] != 114U) return false;
  if (s[44] != 101U) return false;
  if (s[45] != 103U) return false;
  if (s[46] != 105U) return false;
  if (s[47] != 111U) return false;
  if (s[48] != 110U) return false;
  if (s[49] != 115U) return false;
  return true;
}

/* Whether a mask path is `message_storage_policy.enforce_in_transit`. */
static inline bool femu_ps_grpc_topic_path4(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.tpath4 (reveal val_s) (SizeT.v $(n))))
{
  if (n != 41U) return false;
  if (s[0] != 109U) return false;
  if (s[1] != 101U) return false;
  if (s[2] != 115U) return false;
  if (s[3] != 115U) return false;
  if (s[4] != 97U) return false;
  if (s[5] != 103U) return false;
  if (s[6] != 101U) return false;
  if (s[7] != 95U) return false;
  if (s[8] != 115U) return false;
  if (s[9] != 116U) return false;
  if (s[10] != 111U) return false;
  if (s[11] != 114U) return false;
  if (s[12] != 97U) return false;
  if (s[13] != 103U) return false;
  if (s[14] != 101U) return false;
  if (s[15] != 95U) return false;
  if (s[16] != 112U) return false;
  if (s[17] != 111U) return false;
  if (s[18] != 108U) return false;
  if (s[19] != 105U) return false;
  if (s[20] != 99U) return false;
  if (s[21] != 121U) return false;
  if (s[22] != 46U) return false;
  if (s[23] != 101U) return false;
  if (s[24] != 110U) return false;
  if (s[25] != 102U) return false;
  if (s[26] != 111U) return false;
  if (s[27] != 114U) return false;
  if (s[28] != 99U) return false;
  if (s[29] != 101U) return false;
  if (s[30] != 95U) return false;
  if (s[31] != 105U) return false;
  if (s[32] != 110U) return false;
  if (s[33] != 95U) return false;
  if (s[34] != 116U) return false;
  if (s[35] != 114U) return false;
  if (s[36] != 97U) return false;
  if (s[37] != 110U) return false;
  if (s[38] != 115U) return false;
  if (s[39] != 105U) return false;
  if (s[40] != 116U) return false;
  return true;
}

/* `TopicUpdatePaths::from_mask` (convert.rs:464): one of the paths UpdateTopic takes. */
static inline bool femu_ps_grpc_topic_path(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures((_Bool)_inline_pulse($(return) == PsGrpc.tpath (reveal val_s) (SizeT.v $(n))))
{
  if (femu_ps_grpc_topic_path0(s, n)) return true;
  if (femu_ps_grpc_topic_path1(s, n)) return true;
  if (femu_ps_grpc_topic_path2(s, n)) return true;
  if (femu_ps_grpc_topic_path3(s, n)) return true;
  if (femu_ps_grpc_topic_path4(s, n)) return true;
  return false;
}

/* `projects/` at the start. */
#define FEMU_PS_GRPC_PROJECTS(s) (s[0] == 112 && s[1] == 114 && s[2] == 111 && s[3] == 106 && s[4] == 101 && s[5] == 99 && \
  s[6] == 116 && s[7] == 115 && s[8] == 47)

/* `convert::status` (convert.rs:20): the gRPC status of a core error code (out of memory is RESOURCE_EXHAUSTED). */
static inline uint32_t femu_ps_grpc_status_of(uint32_t code, bool out_of_memory)
  _ensures(out_of_memory ==> return == 8)
  _ensures(!out_of_memory ==> return == (code == 0 ? 0 : code == 1 ? 3 : code == 2 ? 5 : code == 3 ? 6 : code == 4 ? 9 :
                                         code == 5 ? 8 : code == 6 ? 12 : 13))
{
  if (out_of_memory) return 8U;
  switch (code) {
    case 0U: return 0U;
    case 1U: return 3U;
    case 2U: return 5U;
    case 3U: return 6U;
    case 4U: return 9U;
    case 5U: return 8U;
    case 6U: return 12U;
    default: return 13U;
  }
}

/* The status authentication gives (`FEMU_PS_AUTH_*`): 1 missing PERMISSION_DENIED, 2 invalid UNAUTHENTICATED, else OK. */
static inline uint32_t femu_ps_grpc_auth_status(uint32_t verdict)
  _ensures(return == (verdict == 1 ? 7 : (verdict == 2 ? 16 : 0)))
{
  if (verdict == 1U) return 7U;
  if (verdict == 2U) return 16U;
  return 0U;
}

/* `project_of` (publisher.rs:31): `projects/{project}` with a non-empty project and no further `/`. */
static inline bool femu_ps_grpc_project_shape(_array const uint8_t *s, size_t n)
  _requires(n <= s._length)
  _ensures(return == (n > 9 && FEMU_PS_GRPC_PROJECTS(s) && _forall(size_t j, (9 <= j && j < n) ==> s[j] != 47)))
{
  if (n <= 9U || !FEMU_PS_GRPC_PROJECTS(s)) return false;
  size_t i = 9U;
  while (i < n)
    _invariant(9 <= i && i <= n && n <= s._length)
    _invariant(_forall(size_t j, (9 <= j && j < i) ==> s[j] != 47))
    _decreases(n - i)
  {
    if (s[i] == 47U) return false;
    i++;
  }
  return true;
}

/* Whether UpdateTopic can run: a mask whose paths are all supported (and at least one) and a topic. */
static inline bool femu_ps_grpc_topic_update_supported(bool has_mask, uint32_t paths, uint32_t known, bool has_topic)
  _ensures(return == (has_mask && paths != 0 && known == paths && has_topic))
{
  return has_mask && paths != 0U && known == paths && has_topic;
}

/* The largest request a method decodes (lib.rs:2127): 10 MiB, one byte more for the strict Publisher. */
static inline uint64_t femu_ps_grpc_decode_limit(bool strict, uint32_t service)
  _ensures(return == 10485760 + ((strict && service == 1) ? 1 : 0))
{
  if (strict && service == 1U) return 10485761U;
  return 10485760U;
}

/* The status of a request that does not decode: prost's refusal INTERNAL (1 `FEMU_PS_PB_ERR_DECODE`), a resource
 * bound RESOURCE_EXHAUSTED. */
static inline uint32_t femu_ps_grpc_decode_status(uint32_t pb_status)
  _ensures(return == (pb_status == 1 ? 13 : 8))
{
  return pb_status == 1U ? 13U : 8U;
}

/* Whether a response of `size` encoded bytes may be sent (tonic's 10 MiB encoder bound). */
static inline bool femu_ps_grpc_encoded_fits(uint64_t size)
  _ensures(return == (size <= 10485760))
{
  return size <= 10485760U;
}

/* The status of a handler that failed: the one it set, or RESOURCE_EXHAUSTED when it set none (out of memory). */
static inline uint32_t femu_ps_grpc_failed_status(uint32_t status)
  _ensures(return == (status == 0 ? 8 : status))
{
  return status == 0U ? 8U : status;
}

/* A strict Pull that delivered nothing and did not ask to return at once waits for the caller to poll again. */
static inline bool femu_ps_grpc_pull_may_wait(bool strict, bool return_immediately, uint64_t received)
  _ensures(return == (strict && !return_immediately && received == 0))
{
  return strict && !return_immediately && received == 0U;
}

/* ListTopicSubscriptions on a topic: 0 NOT_FOUND (strict, missing), 1 list its subscriptions, 2 an empty list. */
static inline uint32_t femu_ps_grpc_topic_subscriptions_action(bool exists, bool strict)
  _ensures(return == (exists ? 1 : (strict ? 0 : 2)))
{
  if (exists) return 1U;
  return strict ? 0U : 2U;
}

/* ListTopicSnapshots reads the registry for an existing topic and always under strict (which reports a missing one). */
static inline bool femu_ps_grpc_topic_snapshots_read(bool exists, bool strict)
  _ensures(return == (exists || strict))
{
  return exists || strict;
}

/* Strict adds the `x-goog-version: v1` push attribute on update, and on create when there is an endpoint. */
static inline bool femu_ps_grpc_adds_version(bool strict, bool always, bool has_endpoint)
  _ensures(return == (strict && (always || has_endpoint)))
{
  return strict && (always || has_endpoint);
}

/* A lookup that returned nothing failed on the core error when there is one, else on memory. */
static inline bool femu_ps_grpc_failure_is_core(uint32_t code)
  _ensures(return == (code != 0))
{
  return code != 0U;
}

/* The message slots Publish allocates: one per message, and one when there are none (so the pointer is real). */
static inline size_t femu_ps_grpc_message_slots(uint32_t count)
  _ensures(return == (count > 0 ? count : 1))
{
  return count > 0U ? (size_t)count : 1U;
}

/* A topic reports its KMS key name only when it has one. */
static inline bool femu_ps_grpc_renders_kms(size_t len)
  _ensures(return == (len > 0))
{
  return len > 0U;
}

#endif
