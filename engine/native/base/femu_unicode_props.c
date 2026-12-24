#include "femu_unicode.h"

/* The property ranges of Unicode, sorted by their first scalar value; fu_prop looks them up. */
const fu_entry femu_unicode_props[FU_PROPS_COUNT] = {
#include "femu_unicode_props.inc"
};
