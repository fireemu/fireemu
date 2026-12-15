#ifndef FEMU_SERDE_JSON_H
#define FEMU_SERDE_JSON_H

#include <stdbool.h>
#include "femu_slice.h"

#define FEMU_SERDE_MAX_DEPTH 127U
/* Longest fixed diagnostic plus two decimal size_t values and a terminator. */
#define FEMU_SERDE_MESSAGE_SIZE 160U
/* Validate one serde_json Value and format the first error with its byte column. */
bool femu_serde_json_check(femu_slice_t text, char message[FEMU_SERDE_MESSAGE_SIZE]);

#endif
