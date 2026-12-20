#ifndef FEMU_PS_DEAD_LETTER_H
#define FEMU_PS_DEAD_LETTER_H

/* Dead-letter forwarding (reference: `PubSubState`, crates/fireemu-core-pubsub/src/state.rs:316-500,2425-2592, and
 * the adapter's `commit_dead_letter` / `retry_pending_dead_letters`, crates/fireemu-adapter-pubsub/src/lib.rs:1135-1195;
 * femu_ps_dead_letter.c).
 *
 * A pull that finds a message whose delivery attempts reached its subscription's `max_delivery_attempts` takes it out
 * of delivery and reserves it for a transfer (femu_ps_delivery.h: a pending forward). The transfer publishes a copy of
 * the message to the dead-letter topic and then acknowledges the source entry. It completes once or not at all: the
 * source is acknowledged only after the destination publication was committed, a completion names the exact pending
 * entry, and a transfer whose reservation is gone (acknowledged, released, the subscription deleted or re-created, a
 * different dead-letter topic configured) is refused.
 *
 * Authority. With enforcement off (the emulator profile) every transfer is authorized and the copy is the source
 * message unchanged. With enforcement on (strict) the copy carries the four `CloudPubSubDeadLetterSource*` attributes,
 * and, while grants are required (the default with enforcement), the transfer needs the source project's configured
 * number and both resource grants of its Pub/Sub service agent
 * `serviceAccount:service-<number>@gcp-sa-pubsub.iam.gserviceaccount.com`: `roles/pubsub.subscriber` on the source
 * subscription and `roles/pubsub.publisher` on the dead-letter topic. Without them the policy has no effect: the
 * message is delivered to the source again and its attempt count keeps growing. A destination in another project is
 * authorized by the same two grants, and refused without them; a destination topic that does not exist holds no
 * grant. A transfer whose authority went away between the pull and the publication goes back to delivery.
 *
 * A destination that refuses the publication (the topic does not exist, its subscriptions are full, memory ran out)
 * leaves the transfer pending; `femu_ps_retry_pending_dead_letters` tries it again. */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "femu_ps_delivery.h"
#include "femu_ps_error.h"
#include "femu_ps_registry.h"
#include "femu_slice.h"
#include "pal.h"

/* `CloudPubSubDeadLetterSourceTopicPublishTime` is at most "-YYYY-MM-DDTHH:MM:SS.fffffffff+00:00" long. */
#define FEMU_PS_DEAD_LETTER_TIME_MAX 40U
/* A project number has at most twenty digits (state.rs:320). */
#define FEMU_PS_PROJECT_NUMBER_MAX 20U

/* --- C-with-PAL kernels (scripts/verify-pal.sh) --- */

/* Whether the `attempt`th delivery used the whole budget of `limit` attempts, so the next pull forwards the message
 * instead of delivering it again (subscription.rs:979): only while a policy is in force and forwarding is authorized. */
bool femu_ps_dead_letter_exhausted(bool has_limit, uint32_t attempt, uint32_t limit)
  _ensures(return == (has_limit && attempt >= limit));
/* The number of fraction digits the strict publish-time attribute keeps for `nanos` (state.rs:452): nine minus the
 * trailing zeros, and none for a whole second. The contract is complete: d digits exactly when 10^(9-d) divides the
 * count (every dropped digit is 0) and 10^(10-d) does not (the last kept digit is not). */
uint32_t femu_ps_fraction_digits(uint32_t nanos)
  _requires(nanos < 1000000000U)
  _ensures(return <= 9U)
  _ensures(nanos == 0U ==> return == 0U)
  _ensures(nanos != 0U ==> return >= 1U)
  _ensures(nanos % 10U != 0U ==> return == 9U)
  _ensures((nanos % 10U == 0U && nanos % 100U != 0U) ==> return == 8U)
  _ensures((nanos % 100U == 0U && nanos % 1000U != 0U) ==> return == 7U)
  _ensures((nanos % 1000U == 0U && nanos % 10000U != 0U) ==> return == 6U)
  _ensures((nanos % 10000U == 0U && nanos % 100000U != 0U) ==> return == 5U)
  _ensures((nanos % 100000U == 0U && nanos % 1000000U != 0U) ==> return == 4U)
  _ensures((nanos % 1000000U == 0U && nanos % 10000000U != 0U) ==> return == 3U)
  _ensures((nanos % 10000000U == 0U && nanos % 100000000U != 0U) ==> return == 2U)
  _ensures((nanos % 100000000U == 0U && nanos != 0U) ==> return == 1U);
/* Whether `number` is a positive decimal string of at most twenty digits without a leading zero (state.rs:320). */
bool femu_ps_project_number_ok(_array const uint8_t *number, size_t len)
  _requires(number._length == len)
  _ensures(return == (0 < len && len <= 20 && number[0] != 48 && _forall(size_t j, j < len ==> 48 <= number[j] && number[j] <= 57)));

/* --- Settings of the registry --- */

/* `set_dead_letter_iam_enforcement` (state.rs:339): strict adapters enforce forwarding authority; setting it also sets
 * whether grants are required to the same value. */
void femu_ps_set_dead_letter_iam_enforcement(femu_ps_registry_t *reg, bool enforce);
/* `set_dead_letter_grants_required` (state.rs:349): false forwards in the strict shape without the two grants. */
void femu_ps_set_dead_letter_grants_required(femu_ps_registry_t *reg, bool required);
bool femu_ps_dead_letter_iam_enforced(const femu_ps_registry_t *reg);
bool femu_ps_dead_letter_grants_required(const femu_ps_registry_t *reg);

/* One project and its number. */
typedef struct {
  femu_slice_t project;
  femu_slice_t number;
} femu_ps_project_number_t;

/* `set_project_numbers` (state.rs:316): replaces every number at once. A later pair for the same project wins; the
 * projects are validated in byte order, then each number. Nothing changes when one is refused or memory runs out. */
bool femu_ps_set_project_numbers(femu_ps_registry_t *reg, const femu_ps_project_number_t *numbers, size_t count,
                                 femu_ps_error_t *err);
/* The number configured for `project`; false when there is none. */
bool femu_ps_project_number(const femu_ps_registry_t *reg, femu_slice_t project, femu_slice_t *number);

/* --- Transfers --- */

/* One exhausted source message waiting for its destination (`DeadLetterForward`). The slices are borrowed (from the
 * registry or from a `femu_ps_forwards_t`); the message is a reference the owner holds. */
typedef struct {
  femu_slice_t source_subscription; /* projects/{p}/subscriptions/{s} */
  femu_slice_t dead_letter_topic;   /* projects/{p}/topics/{t} */
  femu_ps_stored_t *message;
} femu_ps_forward_t;

/* A list of transfers that owns its names and message references. */
typedef struct {
  femu_ps_forward_t *items;
  size_t count;
  uint8_t *names; /* the bytes of every name, in one block */
} femu_ps_forwards_t;

void femu_ps_forwards_init(femu_ps_forwards_t *forwards);
void femu_ps_forwards_free(femu_ps_forwards_t *forwards);

/* `dead_letter_authorized` (state.rs:393): true while enforcement or the grant requirement is off; otherwise the
 * source project has a number and its service agent holds both grants. `source` and `destination` are full names. */
bool femu_ps_dead_letter_authorized(const femu_ps_registry_t *reg, femu_slice_t source, femu_slice_t destination);
/* `can_commit_dead_letter` (state.rs:417): authorized, the source still configures this dead-letter topic, and the
 * source still holds this exact message as a pending transfer. */
bool femu_ps_can_commit_dead_letter(const femu_ps_registry_t *reg, const femu_ps_forward_t *forward);
/* `prepare_dead_letter_publication` (state.rs:432): refuses with FAILED_PRECONDITION (and releases the reservation
 * back to delivery) when the transfer cannot commit; otherwise prepares the publication of the copy at `now`. The
 * caller commits it with `femu_ps_commit_prepared` and then completes the transfer. */
bool femu_ps_prepare_dead_letter_publication(femu_ps_registry_t *reg, const femu_ps_forward_t *forward,
                                             int64_t now_nanos, femu_ps_prepared_t **out, femu_ps_error_t *err);
/* `resume_dead_letter` (state.rs:482): the source delivers the message again from `times` on, its attempts kept. */
void femu_ps_resume_dead_letter(femu_ps_registry_t *reg, const femu_ps_forward_t *forward, femu_ps_times_t times);
/* `commit_dead_letter` (lib.rs:1135): prepare, commit, then complete the source. False when the transfer did not
 * happen (`err` says why); the reservation then stays pending, or went back to delivery when authority was gone. */
bool femu_ps_commit_dead_letter(femu_ps_registry_t *reg, const femu_ps_forward_t *forward, int64_t now_nanos,
                                femu_ps_error_t *err);

/* `pending_dead_letters` (state.rs:553): every reserved transfer of a subscription that still has a dead-letter
 * policy, in subscription name order and log order. */
bool femu_ps_pending_dead_letters(const femu_ps_registry_t *reg, femu_ps_forwards_t *out, femu_ps_error_t *err);
/* `has_pending_dead_letters` (state.rs:575). */
bool femu_ps_has_pending_dead_letters(const femu_ps_registry_t *reg);
/* `retry_pending_dead_letters` (lib.rs:1189): tries every pending transfer once. `*forwarded` (may be NULL) is how many
 * completed. False only when memory for the list ran out (then nothing was tried). */
bool femu_ps_retry_pending_dead_letters(femu_ps_registry_t *reg, int64_t now_nanos, size_t *forwarded,
                                        femu_ps_error_t *err);

/* `pull` (state.rs:2428): `femu_ps_pull`, then each newly exhausted message is forwarded (publication, then source
 * completion); a transfer the destination refuses stays pending. The result's `dead_lettered` lists the messages the
 * pull reserved, forwarded or not. `*forwarded` (may be NULL) is how many transfers completed. */
bool femu_ps_pull_forwarding(femu_ps_registry_t *reg, femu_slice_t subscription, const femu_ps_pull_request_t *request,
                             femu_ps_times_t times, femu_ps_pull_result_t *result, size_t *forwarded,
                             femu_ps_error_t *err);

/* The strict publish-time attribute: RFC 3339 in UTC with the fraction trimmed of trailing zeros and `+00:00` as the
 * offset (state.rs:452-460). Returns its length (no terminator is written beyond it; `out` gets a terminator). */
size_t femu_ps_dead_letter_publish_time(int64_t publish_nanos, char out[FEMU_PS_DEAD_LETTER_TIME_MAX + 1U]);

#endif
