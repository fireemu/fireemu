#ifndef FEMU_STORAGE_INFLATE_PLAN_H
#define FEMU_STORAGE_INFLATE_PLAN_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* The decisions of expanding a request body sent under `Content-Encoding: gzip` (femu_storage.c,
 * storage_request_body): which body is expanded, how much each step may read and write, and how it ends. */

/* What a request may hold around the bytes of its object: the metadata part and the delimiters. It is the room the
 * server leaves an uncompressed request when an object limit is configured. */
#define FEMU_STORAGE_PART_OVERHEAD 4194304

/* A body is expanded only when the header names gzip and the gzip magic is there. A multipart body starts with `--` and
 * no JSON document starts with that magic, so one that was sent as it is under that header keeps its meaning. */
static inline bool femu_storage_gzip_body(bool named, _array const uint8_t *body, size_t len)
  _requires(len <= body._length)
  _ensures(return == (named && len >= 2 && body[0] == 31 && body[1] == 139))
{
  return named && len >= 2U && body[0] == 31U && body[1] == 139U;
}

/* The most bytes a body may expand to. One more than it can always be counted. */
static inline uint64_t femu_storage_inflate_limit(uint64_t object_limit)
  _ensures(return < 0xffffffffffffffff)
  _ensures(object_limit <= 0xffffffffffbffffe ==> return == object_limit + 4194304)
  _ensures(object_limit > 0xffffffffffbffffe ==> return == 0xfffffffffffffffe)
{
  if (object_limit > 0xffffffffffbffffeULL) return 0xfffffffffffffffeULL;
  return object_limit + 4194304ULL;
}

/* How many bytes the next step may write: never none, never past `cap`, and at most one past the limit, which is how a
 * body that is too large shows. */
static inline size_t femu_storage_inflate_room(uint64_t total, uint64_t limit, size_t cap)
  _requires(total <= limit && limit < 0xffffffffffffffff && cap > 0)
  _ensures(return > 0 && return <= cap)
  _ensures((_specint)return <= (_specint)limit - (_specint)total + 1)
  _ensures(return == cap || (_specint)return == (_specint)limit - (_specint)total + 1)
{
  uint64_t room = limit - total + 1ULL;
  return room < (uint64_t)cap ? (size_t)room : cap;
}

/* How many bytes the next step may read of the `left` that remain. */
static inline size_t femu_storage_inflate_feed(size_t left, size_t cap)
  _ensures(return <= left && return <= cap)
  _ensures(return == left || return == cap)
{
  return left < cap ? left : cap;
}

/* What follows a step: 0 another one, 1 the whole body is expanded, 2 another gzip member follows, 3 the body is
 * damaged or cut short, 4 it is larger than the limit. Only 0 and 2 go on, and 0 needs a step that read or wrote
 * something. */
static inline uint32_t femu_storage_inflate_step(bool failed, bool ended, bool moved, bool spent, bool over)
  _ensures(return == (failed ? 3 : over ? 4 : ended ? (spent ? 1 : 2) : moved ? 0 : 3))
{
  if (failed) return 3U;
  if (over) return 4U;
  if (ended) return spent ? 1U : 2U;
  return moved ? 0U : 3U;
}

#endif
