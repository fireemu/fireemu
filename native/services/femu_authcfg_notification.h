#ifndef FEMU_AUTHCFG_NOTIFICATION_H
#define FEMU_AUTHCFG_NOTIFICATION_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "pal.h"

typedef struct {
  bool japanese;
  bool email;
  bool sms;
} femu_authcfg_translation_t;

/* Locale affects both channels. Only existing email objects and SMS content receive translated text. */
static inline femu_authcfg_translation_t femu_authcfg_translation(uint32_t locale_kind, bool ja, uint32_t email_kind,
                                                                 uint32_t sms_kind, bool content)
  _ensures(return.japanese == (locale_kind == 4 && ja))
  _ensures(return.email == (email_kind == 6))
  _ensures(return.sms == (sms_kind == 6 && content))
{
  femu_authcfg_translation_t work = {locale_kind == 4U && ja, email_kind == 6U, sms_kind == 6U && content};
  return work;
}

typedef struct {
  bool initial;
  bool translate;
  bool suppress_false;
} femu_authcfg_member_view_t;

/* The updater needs the stored switches intact. Only a strict response suppresses false multi-tenant switches. */
static inline femu_authcfg_member_view_t femu_authcfg_member_view(bool stored, bool notification, bool multi_tenant, bool response)
  _ensures(return.initial == !stored)
  _ensures(return.translate == notification)
  _ensures(return.suppress_false == (multi_tenant && response))
{
  femu_authcfg_member_view_t view = {!stored, notification, multi_tenant && response};
  return view;
}

#endif
