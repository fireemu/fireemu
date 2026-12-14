#ifndef FEMU_CLI_BANNER_POLICY_H
#define FEMU_CLI_BANNER_POLICY_H

#include <stdbool.h>

/* Without a file declaration the development MFA seed includes an enabled TOTP factor. */
static inline bool banner_totp_note(bool pinned, bool frozen, bool configured, bool mfa_on,
                                    bool from_file, bool has_totp, bool totp_on) {
  return (pinned || frozen) && (configured || (mfa_on && (!from_file || (has_totp && totp_on))));
}

static inline bool banner_appcheck_note(bool served, bool appcheck, bool functions) {
  return served && !appcheck && !functions;
}

#endif
