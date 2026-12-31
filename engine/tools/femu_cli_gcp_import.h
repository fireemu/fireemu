#ifndef FEMU_CLI_GCP_IMPORT_H
#define FEMU_CLI_GCP_IMPORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

bool femu_gcp_text(const uint8_t *s, size_t n);

/* Returns an owned TOML document or NULL after a diagnostic. */
char *femu_cli_gcp_import(const char *project, const char *bundle, const char *quota,
                          const char *profile, const char *quoted_firebase, const char *local_path, bool *partial);
#endif
