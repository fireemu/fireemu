#ifndef FEMU_CALENDAR_ZONE_H
#define FEMU_CALENDAR_ZONE_H

#include "femu_functions.h"

/* Calendar moves and cron share the bundled zone cache and the earlier side of an ambiguous hour. */
bool femu_calendar_zone_open(const char *name, femu_fn_schedule_t *zone);
int64_t femu_calendar_local(const femu_fn_schedule_t *zone, int64_t utc);
int64_t femu_calendar_utc(const femu_fn_schedule_t *zone, int64_t local);

#endif
