#ifndef FEMU_STORAGE_EVENT_H
#define FEMU_STORAGE_EVENT_H

#include "pal.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* An overwrite must keep the previous generation if versioned, even without a subscriber.
 * Otherwise it only needs the old metadata for a Deleted event. Zero means no work. */
static inline uint8_t femu_storage_event_previous(bool versioned, bool subscribed)
  _ensures((return == 3) == versioned)
  _ensures((return == 1) == (!versioned && subscribed))
  _ensures((return == 0) == (!versioned && !subscribed))
{
  if (versioned) return 3U;
  return subscribed ? 1U : 0U;
}

/* Only a missing Firebase disposition receives the inline filename after authorization. */
static inline bool femu_storage_event_default_disposition(bool explicit_empty, size_t length)
  _ensures(return == (!explicit_empty && length == 0))
{
  return !explicit_empty && length == 0U;
}

/* Legacy objects use nonempty values. The shared engine also records explicit empty strings. */
static inline bool femu_storage_event_text(bool present, size_t length)
  _ensures(return == (present || length != 0))
{
  return present || length != 0U;
}

/* Only Firebase metadata responses supply a default for an absent encoding. */
static inline bool femu_storage_public_firebase(bool stored, bool gcs)
  _ensures(return == (!stored && !gcs))
{
  return !stored && !gcs;
}

#endif
