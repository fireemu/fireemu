#ifndef FEMU_PROJECT_SELECTION_H
#define FEMU_PROJECT_SELECTION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "pal.h"

#define FEMU_PROJECT_DEFAULT 0U
#define FEMU_PROJECT_CONFIG 1U
#define FEMU_PROJECT_LITERAL 2U
#define FEMU_PROJECT_ALIAS 3U

/* Look up the requested alias, or "default" when omitted, before choosing the fallback. */
static inline uint32_t femu_project_source(bool configured, bool requested, bool matched)
  _ensures(return == (matched ? 3 : (requested ? 2 : (configured ? 1 : 0))))
{
  if (matched) return FEMU_PROJECT_ALIAS;
  if (requested) return FEMU_PROJECT_LITERAL;
  return configured ? FEMU_PROJECT_CONFIG : FEMU_PROJECT_DEFAULT;
}

/* Leave room for the terminator in the daemon's owned storage. */
static inline bool femu_project_fits(size_t length, size_t capacity)
  _ensures(return == (length > 0 && length <= 63 && length < capacity))
{
  return length > 0U && length <= 63U && length < capacity;
}

#define FEMU_PROJECT_FILE_ABSENT 0U
#define FEMU_PROJECT_FILE_READ 1U
#define FEMU_PROJECT_DIRECTORY_UNKNOWN 2U
#define FEMU_PROJECT_DIRECTORY_WRITABLE 3U
#define FEMU_PROJECT_FILE_WRITABLE 4U

/* The directory refusal takes precedence when both it and the discovered file are writable by others. */
static inline uint32_t femu_project_file_action(bool regular, bool discovered, bool inspected,
                                                 bool directory_writable, bool file_writable)
  _ensures(return == (!regular ? 0 : (!discovered ? 1 : (!inspected ? 2 : (directory_writable ? 3 : (file_writable ? 4 : 1))))))
{
  if (!regular) return FEMU_PROJECT_FILE_ABSENT;
  if (!discovered) return FEMU_PROJECT_FILE_READ;
  if (!inspected) return FEMU_PROJECT_DIRECTORY_UNKNOWN;
  if (directory_writable) return FEMU_PROJECT_DIRECTORY_WRITABLE;
  return file_writable ? FEMU_PROJECT_FILE_WRITABLE : FEMU_PROJECT_FILE_READ;
}

#endif
