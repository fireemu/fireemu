#ifndef FEMU_PS_DIFF_H
#define FEMU_PS_DIFF_H

/* The C side of the Pub/Sub differential oracle (`femu_cli diff-pubsub`, tools/diff-oracle/src/pubsub.rs).
 *
 * Reads one request per line from `in` and writes one answer line per request to `out`. Fields are tab-separated;
 * byte strings are lowercase hex ("" is the empty string); an attribute list is "-" or `hexkey=hexvalue` pairs joined
 * by ",". Answers are `OK[\t...]` or `ERR\t<CODE>\t<hex message>`.
 *
 *   PROJ  <project>                       validate_project
 *   RID   <kind> <id>                     validate_resource_id (kind is plain text)
 *   TPARSE <full> / SPARSE <full>         TopicName / SubscriptionName::parse -> OK <to_full>
 *   TNEW <project> <id> / SNEW ...        TopicName / SubscriptionName::new   -> OK <to_full>
 *   FILTER <source> <attrs>               Filter::parse + matches             -> OK <as_str> <0|1>
 *   MSG <data> <attrs> <ordering_key>     PubsubMessage::validate; <data> may be `*<n>` for n bytes of 0x61
 *   LABEL <key> <value>                   configuration::validate_labels on one pair
 *   CLASS <first> <last>                  one hex digit per scalar in [first, last] (hex numbers): bit 0 letter,
 *                                         bit 1 letter-or-number, bit 2 label value char, bit 3 Debug escapes it
 *   DBG <text>                            Rust `{:?}` of the string -> OK <escaped>
 *   PBGEN / PBDEC                         the protobuf codec (femu_ps_pb_diff.c)
 *   REG <op> ...                          the registry (femu_ps_registry_diff.c)
 *   DLV <op> ...                          publish and delivery on that registry (femu_ps_delivery_diff.c)
 *   DLT <op> ...                          dead-letter forwarding on that registry (femu_ps_dead_letter_diff.c)
 *   SNP <op> ...                          snapshots and seek on that registry (femu_ps_snapshot_diff.c) */

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>

int femu_ps_diff_main(FILE *in, FILE *out);
/* Handles one protobuf command; false when the request is not understood. */
bool femu_ps_pb_diff_handle(FILE *out, char **fields, size_t nf);
/* Handles one registry command; false when the request is not understood. */
bool femu_ps_registry_diff_handle(FILE *out, char **fields, size_t nf);
/* The registry of the `REG` commands (NULL before `REG NEW`). */
struct femu_ps_registry *femu_ps_registry_diff_registry(void);
/* Handles one delivery command; false when the request is not understood. */
bool femu_ps_delivery_diff_handle(FILE *out, char **fields, size_t nf);
/* Handles one dead-letter command; false when the request is not understood. */
bool femu_ps_dead_letter_diff_handle(FILE *out, char **fields, size_t nf);
/* Handles one snapshot or seek command; false when the request is not understood. */
bool femu_ps_snapshot_diff_handle(FILE *out, char **fields, size_t nf);
/* Releases the transfers the dead-letter commands remembered. */
void femu_ps_dead_letter_diff_end(void);
/* Frees the registry the commands worked on. */
void femu_ps_registry_diff_end(void);

#endif
