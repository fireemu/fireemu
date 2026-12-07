------------------------- MODULE ResumableUploadOob -------------------------
EXTENDS Naturals, FiniteSets

(* Formal TLA+ specification of Milestone 6 stateful session protocols:
 * 1. Storage Resumable Upload lifecycle (`/v0` `X-Goog-Upload-*` & GCS `Content-Range` `308`/`499`):
 *    - Slots hold a strictly monotonic session identifier `upId` (`nextUpId`); when a terminal slot
 *      (`"Final"`, `"Denied"`, `"Cancelled"`) is recycled (`alloc_upload_slot`), it receives a strictly
 *      larger `upId` so no old `upload_id` can ever resurrect or mutate a terminal session.
 *    - `"Active"` sessions accept intermediate chunks (`AppendChunk`) and finalizing chunks
 *      (`FinalizeUpload` with `chunkLen \in 0..1`) strictly at `offset == received`, never mutate
 *      retained session state on retryable commit failures (`FinalizeCommitFailRetryable`), transition
 *      irreversibly per `upId` to `"Final"`, `"Denied"`, or `"Cancelled"`, and are wiped cleanly on
 *      `:restore` / `/reset` while committed object snapshots remain intact.
 * 2. Auth Single-Use OOB Confirmation Code lifecycle (`sendOobCode` / `resetPassword` / `update`):
 *    - Issued codes bind the account's `(oobIssuedEmail, oobIssuedTver)` at issuance;
 *    - `InspectOob` (`checkActionCode`: `resetPassword` without `newPassword`) validates `"Issued"`
 *      codes across all OOB kinds (`"Reset"`, `"Verify"`, `"ChangeEmail"`) without consuming them,
 *      provided the bound `(email, tokenVersion)` still matches the live account;
 *    - `ConsumeOob` transitions `"Issued" -> "Consumed"` atomically when `(email, tokenVersion)` matches
 *      (advancing `acctTver` on `"Reset"` and updating `acctEmail` on `"ChangeEmail"`), while stale-epoch
 *      codes after recycle, password reset, or email change are retired (`RetireStaleOob`) without applying;
 *    - `:restore` restores checkpointed account/OOB state while keeping monotonic counters (`nextUpId`,
 *      `nextOobSeq`, `nextTver`) strictly non-decreasing.
 *)

Uploads == {1}
OobSlots == {1}
Emails == {1, 2}
OobKinds == {"Reset", "Verify", "ChangeEmail"}
MaxBytes == 2
MaxSeq == 2
MaxUploadSeq == 2
MaxTver == 3

VARIABLES
  upState,         \* [Uploads -> {"None", "Active", "Final", "Denied", "Cancelled"}]
  upId,            \* [Uploads -> 0..MaxUploadSeq] (`0` when `"None"`)
  upReceived,      \* [Uploads -> 0..MaxBytes]
  upOwnerAuth,     \* [Uploads -> {0, 1, 2}] (starter auth identity bound on `/v0` start)
  nextUpId,        \* 1..(MaxUploadSeq + 1) (strictly non-decreasing across `:restore` and `/reset`)
  liveObjBytes,    \* [Uploads -> 0..(MaxBytes + 1)] (`MaxBytes + 1` = absent)
  acctEmail,       \* Emails (live account email)
  acctTver,        \* 1..MaxTver (live account `tokenVersion`)
  nextTver,        \* 2..(MaxTver + 1) (service-wide monotonic `next_token_version`)
  snapValid,       \* BOOLEAN
  snapObjBytes,    \* [Uploads -> 0..(MaxBytes + 1)]
  snapAcctEmail,   \* Emails
  snapAcctTver,    \* 1..MaxTver
  snapOobState,    \* [OobSlots -> {"None", "Issued", "Consumed", "Retired"}]
  snapOobKind,     \* [OobSlots -> OobKinds]
  snapOobEmail,    \* [OobSlots -> Emails]
  snapOobTargetEm, \* [OobSlots -> Emails]
  snapOobTver,     \* [OobSlots -> 1..MaxTver]
  snapOobConsumed, \* [OobSlots -> 0..2]
  oobState,        \* [OobSlots -> {"None", "Issued", "Consumed", "Retired"}]
  oobKind,         \* [OobSlots -> OobKinds]
  oobIssuedEmail,  \* [OobSlots -> Emails]
  oobTargetEmail,  \* [OobSlots -> Emails] (`newEmail` for `"ChangeEmail"`)
  oobIssuedTver,   \* [OobSlots -> 1..MaxTver]
  oobConsumeCount, \* [OobSlots -> 0..2] (must never exceed 1 for any single issuance!)
  nextOobSeq,      \* 1..(MaxSeq + 1) (strictly non-decreasing across `:restore` and `/reset`)
  justReset        \* BOOLEAN (`TRUE` immediately after `RestoreCheckpoint` / `ResetSessionOrWipeAccounts`)

vars == <<upState, upId, upReceived, upOwnerAuth, nextUpId, liveObjBytes,
          acctEmail, acctTver, nextTver,
          snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
          snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed,
          oobState, oobKind, oobIssuedEmail, oobTargetEmail, oobIssuedTver, oobConsumeCount,
          nextOobSeq, justReset>>

Absent == MaxBytes + 1

TypeOK ==
  /\ upState \in [Uploads -> {"None", "Active", "Final", "Denied", "Cancelled"}]
  /\ upId \in [Uploads -> 0..MaxUploadSeq]
  /\ upReceived \in [Uploads -> 0..MaxBytes]
  /\ upOwnerAuth \in [Uploads -> {0, 1, 2}]
  /\ nextUpId \in 1..(MaxUploadSeq + 1)
  /\ liveObjBytes \in [Uploads -> 0..Absent]
  /\ acctEmail \in Emails
  /\ acctTver \in 1..MaxTver
  /\ nextTver \in 2..(MaxTver + 1)
  /\ snapValid \in BOOLEAN
  /\ snapObjBytes \in [Uploads -> 0..Absent]
  /\ snapAcctEmail \in Emails
  /\ snapAcctTver \in 1..MaxTver
  /\ snapOobState \in [OobSlots -> {"None", "Issued", "Consumed", "Retired"}]
  /\ snapOobKind \in [OobSlots -> OobKinds]
  /\ snapOobEmail \in [OobSlots -> Emails]
  /\ snapOobTargetEm \in [OobSlots -> Emails]
  /\ snapOobTver \in [OobSlots -> 1..MaxTver]
  /\ snapOobConsumed \in [OobSlots -> 0..2]
  /\ oobState \in [OobSlots -> {"None", "Issued", "Consumed", "Retired"}]
  /\ oobKind \in [OobSlots -> OobKinds]
  /\ oobIssuedEmail \in [OobSlots -> Emails]
  /\ oobTargetEmail \in [OobSlots -> Emails]
  /\ oobIssuedTver \in [OobSlots -> 1..MaxTver]
  /\ oobConsumeCount \in [OobSlots -> 0..2]
  /\ nextOobSeq \in 1..(MaxSeq + 1)
  /\ justReset \in BOOLEAN

Init ==
  /\ upState = [u \in Uploads |-> "None"]
  /\ upId = [u \in Uploads |-> 0]
  /\ upReceived = [u \in Uploads |-> 0]
  /\ upOwnerAuth = [u \in Uploads |-> 0]
  /\ nextUpId = 1
  /\ liveObjBytes = [u \in Uploads |-> Absent]
  /\ acctEmail = 1
  /\ acctTver = 1
  /\ nextTver = 2
  /\ snapValid = FALSE
  /\ snapObjBytes = [u \in Uploads |-> Absent]
  /\ snapAcctEmail = 1
  /\ snapAcctTver = 1
  /\ snapOobState = [c \in OobSlots |-> "None"]
  /\ snapOobKind = [c \in OobSlots |-> "Reset"]
  /\ snapOobEmail = [c \in OobSlots |-> 1]
  /\ snapOobTargetEm = [c \in OobSlots |-> 1]
  /\ snapOobTver = [c \in OobSlots |-> 1]
  /\ snapOobConsumed = [c \in OobSlots |-> 0]
  /\ oobState = [c \in OobSlots |-> "None"]
  /\ oobKind = [c \in OobSlots |-> "Reset"]
  /\ oobIssuedEmail = [c \in OobSlots |-> 1]
  /\ oobTargetEmail = [c \in OobSlots |-> 1]
  /\ oobIssuedTver = [c \in OobSlots |-> 1]
  /\ oobConsumeCount = [c \in OobSlots |-> 0]
  /\ nextOobSeq = 1
  /\ justReset = FALSE

(* Starts a new upload in a free slot OR recycles a terminal slot (`alloc_upload_slot`) with a fresh `upId`. *)
StartUpload(u, caller) ==
  /\ upState[u] \in {"None", "Final", "Denied", "Cancelled"}
  /\ nextUpId <= MaxUploadSeq
  /\ caller \in {1, 2}
  /\ upState' = [upState EXCEPT ![u] = "Active"]
  /\ upId' = [upId EXCEPT ![u] = nextUpId]
  /\ upReceived' = [upReceived EXCEPT ![u] = 0]
  /\ upOwnerAuth' = [upOwnerAuth EXCEPT ![u] = caller]
  /\ nextUpId' = nextUpId + 1
  /\ justReset' = FALSE
  /\ UNCHANGED <<liveObjBytes, acctEmail, acctTver, nextTver,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed,
                 oobState, oobKind, oobIssuedEmail, oobTargetEmail, oobIssuedTver, oobConsumeCount, nextOobSeq>>

AppendChunk(u, caller, offset, chunkLen) ==
  /\ upState[u] = "Active"
  /\ caller = upOwnerAuth[u]
  /\ offset = upReceived[u]
  /\ chunkLen \in 1..MaxBytes
  /\ upReceived[u] + chunkLen <= MaxBytes
  /\ upReceived' = [upReceived EXCEPT ![u] = upReceived[u] + chunkLen]
  /\ justReset' = FALSE
  /\ UNCHANGED <<upState, upId, upOwnerAuth, nextUpId, liveObjBytes,
                 acctEmail, acctTver, nextTver,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed,
                 oobState, oobKind, oobIssuedEmail, oobTargetEmail, oobIssuedTver, oobConsumeCount, nextOobSeq>>

(* Retryable `500` OOM during `build_final_upload_media` / `commit_storage_object` leaves session untouched. *)
FinalizeCommitFailRetryable(u, caller, offset, chunkLen) ==
  /\ upState[u] = "Active"
  /\ caller = upOwnerAuth[u]
  /\ offset = upReceived[u]
  /\ chunkLen \in 0..1
  /\ upReceived[u] + chunkLen <= MaxBytes
  /\ UNCHANGED vars

FinalizeUpload(u, caller, offset, chunkLen, rulesAllow) ==
  /\ upState[u] = "Active"
  /\ caller = upOwnerAuth[u]
  /\ offset = upReceived[u]
  /\ chunkLen \in 0..1
  /\ upReceived[u] + chunkLen <= MaxBytes
  /\ LET finalBytes == upReceived[u] + chunkLen IN
       /\ upReceived' = [upReceived EXCEPT ![u] = finalBytes]
       /\ upState' = [upState EXCEPT ![u] = IF rulesAllow THEN "Final" ELSE "Denied"]
       /\ liveObjBytes' = IF rulesAllow
                            THEN [liveObjBytes EXCEPT ![u] = finalBytes]
                            ELSE liveObjBytes
  /\ justReset' = FALSE
  /\ UNCHANGED <<upId, upOwnerAuth, nextUpId,
                 acctEmail, acctTver, nextTver,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed,
                 oobState, oobKind, oobIssuedEmail, oobTargetEmail, oobIssuedTver, oobConsumeCount, nextOobSeq>>

CancelUpload(u, caller) ==
  /\ upState[u] = "Active"
  /\ caller = upOwnerAuth[u]
  /\ upState' = [upState EXCEPT ![u] = "Cancelled"]
  /\ justReset' = FALSE
  /\ UNCHANGED <<upId, upReceived, upOwnerAuth, nextUpId, liveObjBytes,
                 acctEmail, acctTver, nextTver,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed,
                 oobState, oobKind, oobIssuedEmail, oobTargetEmail, oobIssuedTver, oobConsumeCount, nextOobSeq>>

(* Direct `accounts:update` email change (`tokenVersion` unchanged) or verified-IDP recycle (`tokenVersion` advances). *)
DirectUpdateEmail(newEm) ==
  /\ newEm \in Emails
  /\ newEm /= acctEmail
  /\ acctEmail' = newEm
  /\ justReset' = FALSE
  /\ UNCHANGED <<upState, upId, upReceived, upOwnerAuth, nextUpId, liveObjBytes,
                 acctTver, nextTver,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed,
                 oobState, oobKind, oobIssuedEmail, oobTargetEmail, oobIssuedTver, oobConsumeCount, nextOobSeq>>

RecycleAccountOrRecreateUid ==
  /\ nextTver <= MaxTver
  /\ acctTver' = nextTver
  /\ nextTver' = nextTver + 1
  /\ justReset' = FALSE
  /\ UNCHANGED <<upState, upId, upReceived, upOwnerAuth, nextUpId, liveObjBytes,
                 acctEmail,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed,
                 oobState, oobKind, oobIssuedEmail, oobTargetEmail, oobIssuedTver, oobConsumeCount, nextOobSeq>>

IssueOob(c, k, targetEm) ==
  /\ oobState[c] \in {"None", "Consumed", "Retired"}
  /\ nextOobSeq <= MaxSeq
  /\ oobState' = [oobState EXCEPT ![c] = "Issued"]
  /\ oobKind' = [oobKind EXCEPT ![c] = k]
  /\ oobIssuedEmail' = [oobIssuedEmail EXCEPT ![c] = acctEmail]
  /\ oobTargetEmail' = [oobTargetEmail EXCEPT ![c] = IF k = "ChangeEmail" THEN targetEm ELSE acctEmail]
  /\ oobIssuedTver' = [oobIssuedTver EXCEPT ![c] = acctTver]
  /\ oobConsumeCount' = [oobConsumeCount EXCEPT ![c] = 0]
  /\ nextOobSeq' = nextOobSeq + 1
  /\ justReset' = FALSE
  /\ UNCHANGED <<upState, upId, upReceived, upOwnerAuth, nextUpId, liveObjBytes,
                 acctEmail, acctTver, nextTver,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed>>

OobEpochValid(c) ==
  /\ oobIssuedEmail[c] = acctEmail
  /\ oobIssuedTver[c] = acctTver

(* `checkActionCode`: inspects ANY live OOB kind (`"Reset"`, `"Verify"`, `"ChangeEmail"`) iff bound epoch/email matches. *)
InspectOob(c) ==
  /\ oobState[c] = "Issued"
  /\ oobKind[c] \in OobKinds
  /\ OobEpochValid(c)
  /\ UNCHANGED vars

ConsumeOob(c, reqKind) ==
  /\ oobState[c] = "Issued"
  /\ oobKind[c] = reqKind
  /\ OobEpochValid(c)
  /\ (reqKind = "Reset" => nextTver <= MaxTver)
  /\ oobState' = [oobState EXCEPT ![c] = "Consumed"]
  /\ oobConsumeCount' = [oobConsumeCount EXCEPT ![c] = oobConsumeCount[c] + 1]
  /\ acctEmail' = IF reqKind = "ChangeEmail" THEN oobTargetEmail[c] ELSE acctEmail
  /\ acctTver' = IF reqKind = "Reset" THEN nextTver ELSE acctTver
  /\ nextTver' = IF reqKind = "Reset" THEN nextTver + 1 ELSE nextTver
  /\ justReset' = FALSE
  /\ UNCHANGED <<upState, upId, upReceived, upOwnerAuth, nextUpId, liveObjBytes,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed,
                 oobKind, oobIssuedEmail, oobTargetEmail, oobIssuedTver, nextOobSeq>>

(* Attempting to consume a stale-epoch/stale-email OOB code spends/retires it without modifying the account! *)
RetireStaleOob(c, reqKind) ==
  /\ oobState[c] = "Issued"
  /\ oobKind[c] = reqKind
  /\ ~OobEpochValid(c)
  /\ oobState' = [oobState EXCEPT ![c] = "Retired"]
  /\ justReset' = FALSE
  /\ UNCHANGED <<upState, upId, upReceived, upOwnerAuth, nextUpId, liveObjBytes,
                 acctEmail, acctTver, nextTver,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed,
                 oobKind, oobIssuedEmail, oobTargetEmail, oobIssuedTver, oobConsumeCount, nextOobSeq>>

TakeCheckpoint ==
  /\ snapValid' = TRUE
  /\ snapObjBytes' = liveObjBytes
  /\ snapAcctEmail' = acctEmail
  /\ snapAcctTver' = acctTver
  /\ snapOobState' = oobState
  /\ snapOobKind' = oobKind
  /\ snapOobEmail' = oobIssuedEmail
  /\ snapOobTargetEm' = oobTargetEmail
  /\ snapOobTver' = oobIssuedTver
  /\ snapOobConsumed' = oobConsumeCount
  /\ justReset' = FALSE
  /\ UNCHANGED <<upState, upId, upReceived, upOwnerAuth, nextUpId, liveObjBytes,
                 acctEmail, acctTver, nextTver,
                 oobState, oobKind, oobIssuedEmail, oobTargetEmail, oobIssuedTver, oobConsumeCount, nextOobSeq>>

RestoreCheckpoint ==
  /\ snapValid = TRUE
  /\ liveObjBytes' = snapObjBytes
  /\ acctEmail' = snapAcctEmail
  /\ acctTver' = snapAcctTver
  /\ oobState' = snapOobState
  /\ oobKind' = snapOobKind
  /\ oobIssuedEmail' = snapOobEmail
  /\ oobTargetEmail' = snapOobTargetEm
  /\ oobIssuedTver' = snapOobTver
  /\ oobConsumeCount' = snapOobConsumed
  /\ upState' = [u \in Uploads |-> "None"]
  /\ upId' = [u \in Uploads |-> 0]
  /\ upReceived' = [u \in Uploads |-> 0]
  /\ upOwnerAuth' = [u \in Uploads |-> 0]
  /\ justReset' = TRUE
  /\ UNCHANGED <<nextUpId, nextTver,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed, nextOobSeq>>

ResetSessionOrWipeAccounts ==
  /\ nextTver <= MaxTver
  /\ upState' = [u \in Uploads |-> "None"]
  /\ upId' = [u \in Uploads |-> 0]
  /\ upReceived' = [u \in Uploads |-> 0]
  /\ upOwnerAuth' = [u \in Uploads |-> 0]
  /\ acctEmail' = 1
  /\ acctTver' = nextTver
  /\ nextTver' = nextTver + 1
  /\ oobState' = [c \in OobSlots |-> "None"]
  /\ oobKind' = [c \in OobSlots |-> "Reset"]
  /\ oobIssuedEmail' = [c \in OobSlots |-> 1]
  /\ oobTargetEmail' = [c \in OobSlots |-> 1]
  /\ oobIssuedTver' = [c \in OobSlots |-> 1]
  /\ oobConsumeCount' = [c \in OobSlots |-> 0]
  /\ justReset' = TRUE
  /\ UNCHANGED <<nextUpId, liveObjBytes,
                 snapValid, snapObjBytes, snapAcctEmail, snapAcctTver,
                 snapOobState, snapOobKind, snapOobEmail, snapOobTargetEm, snapOobTver, snapOobConsumed,
                 nextOobSeq>>

Idle == UNCHANGED vars

Next ==
  \/ \E u \in Uploads, caller \in {1, 2} : StartUpload(u, caller)
  \/ \E u \in Uploads, caller \in {1, 2}, off \in 0..MaxBytes, len \in 1..MaxBytes :
       AppendChunk(u, caller, off, len)
  \/ \E u \in Uploads, caller \in {1, 2}, off \in 0..MaxBytes, len \in 0..1 :
       FinalizeCommitFailRetryable(u, caller, off, len)
  \/ \E u \in Uploads, caller \in {1, 2}, off \in 0..MaxBytes, len \in 0..1, allow \in BOOLEAN :
       FinalizeUpload(u, caller, off, len, allow)
  \/ \E u \in Uploads, caller \in {1, 2} : CancelUpload(u, caller)
  \/ \E em \in Emails : DirectUpdateEmail(em)
  \/ RecycleAccountOrRecreateUid
  \/ \E c \in OobSlots, k \in OobKinds, tem \in Emails : IssueOob(c, k, tem)
  \/ \E c \in OobSlots : InspectOob(c)
  \/ \E c \in OobSlots, k \in OobKinds : ConsumeOob(c, k)
  \/ \E c \in OobSlots, k \in OobKinds : RetireStaleOob(c, k)
  \/ TakeCheckpoint
  \/ RestoreCheckpoint
  \/ ResetSessionOrWipeAccounts
  \/ Idle

Spec == Init /\ [][Next]_vars

(* Invariants *)

UploadStateBoundsAndOwnerValid ==
  \A u \in Uploads :
    /\ upReceived[u] <= MaxBytes
    /\ (upState[u] = "None" => (upId[u] = 0 /\ upReceived[u] = 0 /\ upOwnerAuth[u] = 0))
    /\ (upState[u] \in {"Active", "Final", "Denied", "Cancelled"} =>
          (upId[u] >= 1 /\ upId[u] < nextUpId /\ upOwnerAuth[u] \in {1, 2}))
    /\ (liveObjBytes[u] /= Absent => liveObjBytes[u] <= MaxBytes)

(* Temporal transition property across all steps:
 * - Service-wide counters (`nextUpId`, `nextOobSeq`, `nextTver`) are monotonically non-decreasing
 *   across ALL steps (including `:restore` & `/reset`).
 * - On any non-reset/non-restore step (`~justReset'`):
 *   - Within the same upload session (`upId'[u] = upId[u]`): `"Active"` `upReceived` never decreases,
 *     and terminal states (`"Final"`, `"Denied"`, `"Cancelled"`) never mutate `upState`, `upReceived`, or `upOwnerAuth`.
 *   - When a slot's `upId` changes (`upId'[u] /= upId[u]`): the previous slot MUST NOT have been `"Active"`
 *     (only `"None"` or terminal slots may be allocated/recycled), and the new session receives a strictly larger `upId`. *)
NonResetUploadStepSafe ==
  /\ (nextUpId' >= nextUpId)
  /\ (nextOobSeq' >= nextOobSeq)
  /\ (nextTver' >= nextTver)
  /\ (~justReset' =>
        \A u \in Uploads :
          IF upId'[u] = upId[u] THEN
            /\ (upState[u] = "Active" => upReceived'[u] >= upReceived[u])
            /\ (upState[u] \in {"Final", "Denied", "Cancelled"} =>
                  (upState'[u] = upState[u] /\
                   upReceived'[u] = upReceived[u] /\
                   upOwnerAuth'[u] = upOwnerAuth[u]))
          ELSE
            /\ upState[u] \in {"None", "Final", "Denied", "Cancelled"}
            /\ upId'[u] > upId[u]
            /\ upState'[u] = "Active"
            /\ upReceived'[u] = 0)

UploadOffsetsMonotonicAndTerminalImmutable == [][NonResetUploadStepSafe]_vars

ConsumedOobSingleUsePerEpoch ==
  /\ acctTver < nextTver
  /\ \A c \in OobSlots :
       /\ oobConsumeCount[c] <= 1
       /\ (oobState[c] \in {"Issued", "Retired"} => oobConsumeCount[c] = 0)
       /\ (oobState[c] = "Consumed" => oobConsumeCount[c] = 1)
       /\ oobIssuedTver[c] < nextTver
       /\ nextOobSeq >= 1

ResetClearsActiveUploads ==
  justReset => \A u \in Uploads : (upState[u] = "None" /\ upId[u] = 0 /\ upReceived[u] = 0)
=============================================================================
