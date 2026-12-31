#ifndef FEMU_STORAGE_ANSWERS_H
#define FEMU_STORAGE_ANSWERS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"
#include "femu_svc_same.h"

/* What Storage answers and keeps (femu_storage.c): plain statuses, CORS settings, bucket labels, download tokens,
 * checksums, and where an upload's bytes go. */

/* The statuses whose plain answer carries their reason; any other plain answer is empty. */
static inline bool femu_storage_status_has_text(uint32_t status)
  _ensures(return == (status == 200 || status == 400 || status == 403 || status == 404 || status == 501))
{
  if (status == 200U || status == 400U) return true;
  return status == 403U || status == 404U || status == 501U;
}

/* A bucket's own CORS settings decide an answer: strict, for a request that names a bucket outside the JSON API, and on
 * the Firebase API only for a download (`media`). */
static inline bool femu_storage_bucket_cors_applies(bool strict, bool json_endpoint, bool json_route, bool has_bucket,
                                                    bool firebase, bool media)
  _ensures(return == (strict && has_bucket && !json_endpoint && !json_route && (!firebase || media)))
{
  if (!strict || !has_bucket) return false;
  if (json_endpoint || json_route) return false;
  return !firebase || media;
}

/* A bucket label is a string (kind 4); a patch may also remove one with null (kind 0). Kinds as in femu_json.h. */
static inline bool femu_storage_label_kind_ok(uint32_t kind, bool patch)
  _ensures(return == (kind == 4 || (patch && kind == 0)))
{
  if (kind == 4U) return true;
  return patch && kind == 0U;
}

/* A soft-delete retention of no seconds: the number 0 (kind 2) or the string "0" (kind 4). */
static inline bool femu_storage_zero_retention(uint32_t kind, int64_t number, _array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == ((kind == 2 && number == 0) || (kind == 4 && len == 1 && s[0] == 48)))
{
  if (kind == 2U) return number == 0;
  return kind == 4U && len == 1U && s[0] == 48U;
}

static inline bool femu_storage_retention_period(uint64_t seconds)
  _ensures(return == (seconds >= 604800 && seconds <= 7776000))
{
  return seconds >= 604800ULL && seconds <= 7776000ULL;
}

/* Writes a byte as it stands in the text of an XML element and returns its length. */
static inline size_t femu_storage_xml_byte(uint8_t c, _array uint8_t *out)
  _requires(out._length == 5)
  _ensures(out._length == 5)
  _ensures(c == 38 ==> (return == 5 && out[0] == 38 && out[1] == 97 && out[2] == 109 && out[3] == 112 && out[4] == 59))
  _ensures(c == 60 ==> (return == 4 && out[0] == 38 && out[1] == 108 && out[2] == 116 && out[3] == 59))
  _ensures(c == 62 ==> (return == 4 && out[0] == 38 && out[1] == 103 && out[2] == 116 && out[3] == 59))
  _ensures((c != 38 && c != 60 && c != 62) ==> (return == 1 && out[0] == c))
{
  if (c != 38U && c != 60U && c != 62U) {
    out[0] = c;
    return 1U;
  }
  out[0] = 38U;
  if (c == 38U) {
    out[1] = 97U;
    out[2] = 109U;
    out[3] = 112U;
    out[4] = 59U;
    return 5U;
  }
  if (c == 60U) out[1] = 108U; else out[1] = 103U;
  out[2] = 116U;
  out[3] = 59U;
  return 4U;
}

/* A precondition (304/412) or quota (402) refusal takes back the bytes that an active session took since the mark. */
static inline bool femu_storage_rollback_due(uint32_t status, bool active, size_t mark, size_t received, bool declaration_changed)
  _ensures(return == ((status == 304 || status == 402 || status == 412) && active && (mark != received || declaration_changed)))
{
  if ((status != 304U && status != 402U && status != 412U) || !active) return false;
  return mark != received || declaration_changed;
}

/* A download token of `len` bytes offered to an object that holds `count` of them: 0 ignored (empty, or longer than 128
 * bytes), 1 taken unless the object holds it already, 2 refused with all that follow (32 are kept). */
static inline uint32_t femu_storage_token_verdict(size_t len, size_t count)
  _ensures(return == ((len == 0 || len > 128) ? 0 : count >= 32 ? 2 : 1))
{
  if (len == 0U || len > 128U) return 0U;
  return count >= 32U ? 2U : 1U;
}

/* The declared checksum that the received bytes do not have: 1 the MD5, 2 the CRC32C, 0 none. */
static inline uint32_t femu_storage_checksum_fault(bool has_md5, _array const uint8_t *want_md5, _array const uint8_t *md5,
                                                   bool has_crc, _array const uint8_t *want_crc, _array const uint8_t *crc)
  _requires(want_md5._length == 16 && md5._length == 16 && want_crc._length == 4 && crc._length == 4)
  _ensures((return == 1) == (has_md5 && _exists(size_t j, j < 16 && want_md5[j] != md5[j])))
  _ensures((return == 2) == (has_crc && !(has_md5 && _exists(size_t j, j < 16 && want_md5[j] != md5[j])) &&
                             _exists(size_t j, j < 4 && want_crc[j] != crc[j])))
  _ensures(return <= 2)
{
  if (has_md5) {
    bool same = femu_svc_same(want_md5, 16U, md5, 16U);
    if (!same) return 1U;
  }
  if (!has_crc) return 0U;
  bool same_crc = femu_svc_same(want_crc, 4U, crc, 4U);
  return same_crc ? 0U : 2U;
}

/* An object's generation: the microseconds of the clock (0 when it has none to give), never below the next free one. */
static inline uint64_t femu_storage_draw_generation(uint64_t next, uint64_t micros)
  _ensures(return >= next && return >= micros && (return == next || return == micros))
{
  return micros > next ? micros : next;
}

/* An object of `len` bytes is kept in a file: the profile has a threshold, and it is reached. */
static inline bool femu_storage_spills(uint64_t threshold, uint64_t len)
  _ensures(return == (threshold != 0 && len >= threshold))
{
  return threshold != 0U && len >= threshold;
}

/* Where an upload that will hold `next` bytes puts the new ones: 2 the file it has, 1 a new file that also takes the
 * bytes held so far, 0 memory. `*added` is what the file then holds more: the chunk, or everything. */
static inline uint32_t femu_storage_append_place(bool has_file, uint64_t threshold, uint64_t chunk, uint64_t next,
                                                 _out uint64_t *added)
  _ensures(return == (has_file ? 2 : (threshold != 0 && next >= threshold) ? 1 : 0))
  _ensures(*added == (return == 2 ? chunk : return == 1 ? next : 0))
{
  *added = 0U;
  if (has_file) {
    *added = chunk;
    return 2U;
  }
  bool spills = femu_storage_spills(threshold, next);
  if (!spills) return 0U;
  *added = next;
  return 1U;
}

/* A header list that names something: a byte other than commas, spaces and tabs. */
static inline bool femu_storage_names_any(_array const uint8_t *s, size_t len)
  _requires(len <= s._length)
  _ensures(return == _exists(size_t j, j < len && s[j] != 44 && s[j] != 32 && s[j] != 9))
{
  size_t i = 0U;
  while (i < len)
    _invariant(i <= len && len <= s._length)
    _invariant(_forall(size_t j, j < i ==> (s[j] == 44 || s[j] == 32 || s[j] == 9)))
    _decreases(len - i)
  {
    if (s[i] != 44U && s[i] != 32U && s[i] != 9U) return true;
    i++;
  }
  return false;
}

/* What to do about an undeclared bucket when `noted` buckets were reported, at most `most` by name: 1 report it, 2 say
 * once that no more are reported, 0 nothing. A name of no bytes, or of `cap` or more, is not reported. */
static inline uint32_t femu_storage_note_step(size_t len, size_t cap, bool known, size_t noted, size_t most)
  _ensures(return == ((len == 0 || len >= cap || known || noted > most) ? 0 : noted == most ? 2 : 1))
{
  if (len == 0U || len >= cap || known) return 0U;
  if (noted > most) return 0U;
  return noted == most ? 2U : 1U;
}

/* The `length` bytes from `offset` lie within `total` bytes. */
static inline bool femu_storage_span_held(size_t offset, size_t length, size_t total)
  _ensures(return == ((_specint)offset + length <= (_specint)total))
{
  if (offset > total) return false;
  return length <= total - offset;
}

#endif
