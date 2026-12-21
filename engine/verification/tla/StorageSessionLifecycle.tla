---------------------------- MODULE StorageSessionLifecycle ----------------------------
(* The phases of one resumable upload session and the answers to commands sent into it, as femu_storage.c
   (`se_fb_resumable`, `se_gcs_resumable_put`, `se_gcs_upload` DELETE, `se_session_digests`) implements the reference
   (storage.rs `fb_resumable_command`, `gcs_resumable_put`, `gcs_upload`; store.rs `UploadState`, `cancel_upload`,
   `append_upload_owned`, `commit_upload`):
   - a session is active until it is finalized (an object is published), refused by the rules (denied), cancelled, or
     ended by a checksum mismatch (the reference's `Aborted`, which reads as cancelled);
   - an ended session never becomes active again and never changes how it ended;
   - only the finalization of an active session publishes, and exactly once;
   - a cancel of a finalized or denied session is refused (400) and changes nothing; a cancelled one cancels again;
   - a chunk into an ended session is refused: 499 on the JSON API when cancelled, the bare 400 otherwise (the
     emulator profile replays 403 on the Firebase dialect for a denied session);
   - the running digest never covers more bytes than the session holds, and catching up changes no answer. *)
EXTENDS Naturals

CONSTANTS MaxBytes,        \* the bytes a session may hold
          CancelFinished   \* TRUE is the negative variant: a cancel also ends a denied session (the defect fixed here)

VARIABLES strict, phase, received, hashed, published, wasDenied, publications, last

vars == <<strict, phase, received, hashed, published, wasDenied, publications, last>>

Phases == {"active", "final", "denied", "cancelled"}
Dialects == {"firebase", "json"}
Kinds == {"none", "chunk", "finalize", "cancel", "query", "digest"}

TypeOK ==
  /\ strict \in BOOLEAN
  /\ phase \in Phases
  /\ received \in 0..MaxBytes
  /\ hashed \in 0..MaxBytes
  /\ published \in BOOLEAN
  /\ wasDenied \in BOOLEAN
  /\ publications \in 0..2
  /\ last \in [kind : Kinds, dialect : Dialects \cup {"none"}, status : {0, 200, 308, 400, 403, 499}, before : Phases]

(* The profile is fixed for the life of the server; both are explored. *)
Init ==
  /\ strict \in BOOLEAN
  /\ phase = "active"
  /\ received = 0
  /\ hashed = 0
  /\ published = FALSE
  /\ wasDenied = FALSE
  /\ publications = 0
  /\ last = [kind |-> "none", dialect |-> "none", status |-> 0, before |-> "active"]

Answer(k, d, st) == last' = [kind |-> k, dialect |-> d, status |-> st, before |-> phase]

(* The answer to a chunk sent into a session that has ended. *)
EndedChunkStatus(d) ==
  IF d = "json" THEN (IF phase = "cancelled" THEN 499 ELSE 400)
  ELSE IF phase = "denied" /\ ~strict THEN 403 ELSE 400

(* A chunk at the right offset (`rightOffset`) is appended; any other chunk and any chunk into an ended session is
   refused and changes nothing. *)
Chunk(d, rightOffset) ==
  /\ IF phase = "active" /\ rightOffset /\ received < MaxBytes
     THEN /\ received' = received + 1
          /\ Answer("chunk", d, IF d = "json" THEN 308 ELSE 200)
     ELSE /\ received' = received
          /\ Answer("chunk", d, IF phase = "active" THEN 400 ELSE EndedChunkStatus(d))
  /\ UNCHANGED <<phase, hashed, published, wasDenied, publications>>

(* The running digest catches up with the bytes held (a 308's checksums, the checksum check at finalization). *)
Digest ==
  /\ phase = "active"
  /\ hashed' = received
  /\ Answer("digest", "none", 0)
  /\ UNCHANGED <<phase, received, published, wasDenied, publications>>

(* A finalization without a chunk: the rules allow or deny (Firebase dialect only), the declared checksums hold or do
   not (strict only). A repeated finalize replays the first outcome. *)
Finalize(d, allowed, checksumsHold) ==
  /\ \/ /\ phase = "active"
        /\ hashed' = received
        /\ IF strict /\ ~checksumsHold
           THEN /\ phase' = "cancelled"
                /\ Answer("finalize", d, 400)
                /\ UNCHANGED <<published, wasDenied, publications>>
           ELSE IF d = "firebase" /\ ~allowed
           THEN /\ phase' = "denied"
                /\ wasDenied' = TRUE
                /\ Answer("finalize", d, 403)
                /\ UNCHANGED <<published, publications>>
           ELSE /\ phase' = "final"
                /\ published' = TRUE
                /\ publications' = publications + 1
                /\ Answer("finalize", d, 200)
                /\ UNCHANGED wasDenied
     \/ /\ phase # "active"
        /\ Answer("finalize", d, CASE phase = "final" -> 200
                                    [] phase = "denied" -> 403
                                    [] OTHER -> IF d = "json" THEN 499 ELSE 400)
        /\ UNCHANGED <<phase, hashed, published, wasDenied, publications>>
  /\ UNCHANGED received

(* A cancel ends an active session and is accepted again by a cancelled one; a finished session refuses it. *)
Cancel(d) ==
  /\ IF phase \in {"active", "cancelled"} \/ (CancelFinished /\ phase = "denied")
     THEN /\ phase' = "cancelled"
          /\ Answer("cancel", d, IF d = "json" THEN 499 ELSE 200)
     ELSE /\ phase' = phase
          /\ Answer("cancel", d, 400)
  /\ UNCHANGED <<received, hashed, published, wasDenied, publications>>

(* A status query changes nothing. *)
Query(d) ==
  /\ Answer("query", d, CASE d = "firebase" -> 200
                           [] phase = "active" -> 308
                           [] phase = "final" -> 200
                           [] phase = "cancelled" -> 499
                           [] OTHER -> 400)
  /\ UNCHANGED <<phase, received, hashed, published, wasDenied, publications>>

Command ==
  \/ \E d \in Dialects, r \in BOOLEAN : Chunk(d, r)
  \/ Digest
  \/ \E d \in Dialects, a \in BOOLEAN, h \in BOOLEAN : Finalize(d, a, h)
  \/ \E d \in Dialects : Cancel(d)
  \/ \E d \in Dialects : Query(d)

(* The stutter keeps a quiescent session from reading as a deadlock. *)
Next == (Command /\ strict' = strict) \/ UNCHANGED vars

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Invariants *)

HashedWithinReceived == hashed <= received
PublishedIffFinal == published <=> phase = "final"
PublishedOnce == publications <= 1
(* A session the rules refused stays refused: no cancel relabels it. *)
DeniedStays == wasDenied => phase = "denied"
(* A cancel of a finished session was refused; any other cancel was accepted. *)
CancelAnswers ==
  last.kind = "cancel" =>
    IF last.before \in {"final", "denied"} THEN last.status = 400 /\ phase = last.before
    ELSE last.status \in {200, 499} /\ phase = "cancelled"
(* A chunk never ended or revived a session, and a chunk into an ended one was refused. *)
ChunkAnswers ==
  last.kind = "chunk" =>
    /\ phase = last.before
    /\ last.before # "active" => last.status \in {400, 403, 499}
    /\ (last.before # "active" /\ strict /\ last.dialect = "firebase") => last.status = 400
    /\ (last.before = "cancelled" /\ last.dialect = "json") => last.status = 499

(* Transition properties *)
Ended == phase # "active"
EndedIsFinal == [][Ended => phase' = phase]_vars
OnlyFinalizationPublishes == [][published' # published => (phase = "active" /\ phase' = "final")]_vars
RefusalChangesNothing ==
  [][(last'.status \in {400, 403, 499} /\ last'.kind \in {"chunk", "cancel", "query"} /\ last'.before # "active")
       => <<phase, received, published>>' = <<phase, received, published>>]_vars
ReceivedOnlyGrowsByChunks == [][received' # received => (phase = "active" /\ received' = received + 1)]_vars
=============================================================================
