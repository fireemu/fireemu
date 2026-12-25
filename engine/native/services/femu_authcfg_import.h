#ifndef FEMU_AUTHCFG_IMPORT_H
#define FEMU_AUTHCFG_IMPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "pal.h"

typedef enum { FEMU_AUTHCFG_BAD_PERMISSION, FEMU_AUTHCFG_SIGNUP, FEMU_AUTHCFG_DELETION } femu_authcfg_permission_t;

/* The artifact has two boolean permission slots. Neither a new key nor a different scalar type is representable. */
static inline femu_authcfg_permission_t femu_authcfg_permission_slot(bool signup, bool deletion, uint32_t kind)
  _ensures(return == (kind != 1 ? 0 : (signup ? 1 : (deletion ? 2 : 0))))
{
  if (kind != 1U) return FEMU_AUTHCFG_BAD_PERMISSION;
  if (signup) return FEMU_AUTHCFG_SIGNUP;
  if (deletion) return FEMU_AUTHCFG_DELETION;
  return FEMU_AUTHCFG_BAD_PERMISSION;
}

typedef enum {
  FEMU_AUTHCFG_UNSUPPORTED,
  FEMU_AUTHCFG_PERMISSIONS,
  FEMU_AUTHCFG_MEMBERS,
  FEMU_AUTHCFG_SIMULATION,
  FEMU_AUTHCFG_TEMPORARY,
  FEMU_AUTHCFG_INTERNAL
} femu_authcfg_export_t;

/* Seeded authorized domains may be regenerated. A runtime change cannot be silently lost during export. */
static inline femu_authcfg_export_t femu_authcfg_export_field(bool stored, bool permissions, bool members, bool simulation,
                                                             bool temporary, bool signin, bool generation, bool domains)
  _ensures(permissions ==> return == 1)
  _ensures(!permissions && members ==> return == 2)
  _ensures(!permissions && !members && simulation ==> return == 3)
  _ensures(!permissions && !members && !simulation && temporary ==> return == 4)
  _ensures(!permissions && !members && !simulation && !temporary ==> return == (signin || generation || (!stored && domains) ? 5 : 0))
{
  if (permissions) return FEMU_AUTHCFG_PERMISSIONS;
  if (members) return FEMU_AUTHCFG_MEMBERS;
  if (simulation) return FEMU_AUTHCFG_SIMULATION;
  if (temporary) return FEMU_AUTHCFG_TEMPORARY;
  if (signin || generation || (!stored && domains)) return FEMU_AUTHCFG_INTERNAL;
  return FEMU_AUTHCFG_UNSUPPORTED;
}

typedef struct {
  bool write;
  bool duplicates;
  bool privacy;
} femu_authcfg_flags_t;

/* Profile settings override the artifact. An explicit per-project privacy setting has highest precedence. */
static inline femu_authcfg_flags_t femu_authcfg_import_flags(bool duplicates, bool privacy, bool fixed_duplicates, bool fixed_privacy,
                                                           bool has_duplicates, bool imported_duplicates, bool has_privacy,
                                                           bool imported_privacy, bool project, bool project_privacy)
  _ensures(return.write == (has_duplicates || has_privacy || project))
  _ensures(return.duplicates == (has_duplicates && !fixed_duplicates ? imported_duplicates : duplicates))
  _ensures(return.privacy == (project ? project_privacy : (has_privacy && !fixed_privacy ? imported_privacy : privacy)))
{
  femu_authcfg_flags_t flags = {has_duplicates || has_privacy || project, duplicates, privacy};
  if (!fixed_duplicates && has_duplicates) flags.duplicates = imported_duplicates;
  if (project) flags.privacy = project_privacy;
  else if (!fixed_privacy && has_privacy) flags.privacy = imported_privacy;
  return flags;
}

typedef struct {
  bool write;
  bool permissions;
  bool simulation;
  bool temporary;
} femu_authcfg_import_t;

/* Rebuild the document only for settings that survive the profile and project overrides. */
static inline femu_authcfg_import_t femu_authcfg_import_plan(bool members, bool password, bool project_permissions,
                                                            bool fixed_permissions, bool permissions, bool fixed_simulation,
                                                            bool simulation, bool fixed_temporary, bool temporary)
  _ensures(return.permissions == (!project_permissions && !fixed_permissions && permissions))
  _ensures(return.simulation == (!fixed_simulation && simulation))
  _ensures(return.temporary == (!fixed_temporary && temporary))
  _ensures(return.write == (members || password || project_permissions || return.permissions || return.simulation || return.temporary))
{
  femu_authcfg_import_t use;
  use.permissions = permissions && !fixed_permissions && !project_permissions;
  use.simulation = simulation && !fixed_simulation;
  use.temporary = temporary && !fixed_temporary;
  use.write = members || password || project_permissions || use.permissions || use.simulation || use.temporary;
  return use;
}

#endif
