#ifndef FEMU_STORAGE_DISPOSITION_H
#define FEMU_STORAGE_DISPOSITION_H

#include <stdbool.h>

#include "femu_arena.h"

/* The Content-Disposition values of the Storage emulator (femu_storage.c), as the reference's storage.rs writes
 * them. The file name is the object name after its last '/', each byte kept when it is an ASCII letter, digit or
 * one of -_.!~|`^ (all RFC 5987 attr-char) and percent-encoded with upper-case hex otherwise. */

/* What an upload without a disposition stores: inline; filename*=utf-8''<name>. Empty on OOM. */
femu_slice_t femu_storage_default_disposition(femu_arena_t *arena, femu_slice_t name);

/* The header of a media read: the stored value up to its first "; filename*=" (attachment when none is stored;
 * an empty stored value stays empty), then "; filename*=<name>", without a charset, as the official emulator sends
 * it. False on OOM. */
bool femu_storage_read_disposition(femu_arena_t *arena, bool has_stored, femu_slice_t stored, femu_slice_t name,
                                   femu_slice_t *out);

#endif
