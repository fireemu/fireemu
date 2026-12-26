#ifndef FEMU_AUTH_ARTIFACT_SETTINGS_H
#define FEMU_AUTH_ARTIFACT_SETTINGS_H

#include "femu_services.h"

typedef struct {
  bool present;
  bool enabled;
} femu_auth_artifact_flag_t;

struct femu_auth_artifact_project {
  femu_auth_artifact_flag_t duplicate_emails;
  femu_auth_artifact_flag_t email_privacy;
  femu_auth_artifact_flag_t disable_signup;
  femu_auth_artifact_flag_t disable_deletion;
  /* Import keeps the validated store representation in the startup arena through service initialization. */
  const femu_json_val_t *members;
  const femu_json_val_t *quota_simulation;
  const femu_json_val_t *sign_up_quota;
  /* Export keeps the complete sidecar in the publication arena. An empty slice means no sidecar. */
  femu_slice_t sidecar;
  bool omit_mfa, omit_domains, omit_policy;
};

bool femu_auth_artifact_read_settings(femu_slice_t project, femu_slice_t text, femu_arena_t *arena,
                                      femu_auth_artifact_project_t *out);
const char *femu_auth_artifact_export_project(const femu_services_t *svc, femu_arena_t *arena,
                                               femu_auth_artifact_project_t *out);

#endif
