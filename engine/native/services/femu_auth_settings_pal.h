#ifndef FEMU_AUTH_SETTINGS_PAL_H
#define FEMU_AUTH_SETTINGS_PAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

/* A project-only sidecar must contain exactly the four envelope fields and only configMembers under project. */
static inline bool femu_auth_settings_envelope(int64_t version, size_t root_fields, size_t project_fields,
                                               size_t namespaces, bool same_project)
  _ensures(return == ((version == 1 || version == 2) && root_fields == 4 && project_fields == 1 && namespaces == 0 && same_project))
{
  return (version == 1 || version == 2) && root_fields == 4U && project_fields == 1U && namespaces == 0U && same_project;
}

/* The mask contains one path for every non-null public member. Reject empty or partially recognized documents. */
static inline bool femu_auth_settings_members(size_t fields, size_t recognized, size_t capacity)
  _ensures(return == (fields > 0 && recognized == fields && recognized <= capacity))
{
  return fields != 0U && fields == recognized && fields <= capacity;
}

#endif
