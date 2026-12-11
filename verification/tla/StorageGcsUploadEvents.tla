------------------------- MODULE StorageGcsUploadEvents -------------------------
EXTENDS Sequences

VARIABLES live, events, batch, phase, mode
vars == <<live, events, batch, phase, mode>>

Init ==
  /\ mode \in {"new", "replace", "versioned"}
  /\ live = IF mode = "new" THEN "none" ELSE "old"
  /\ events = <<>>
  /\ batch = <<>>
  /\ phase = "start"

StageDelete ==
  /\ phase = "start" /\ mode = "replace"
  /\ batch' = <<"oldDeleted">> /\ phase' = "delete"
  /\ UNCHANGED <<live, events, mode>>

StageFinalize ==
  /\ IF mode = "replace" THEN phase = "delete" ELSE phase = "start"
  /\ batch' = Append(batch, "newFinalized")
  /\ phase' = "finalize"
  /\ UNCHANGED <<live, events, mode>>

Commit ==
  /\ phase = "finalize"
  /\ live' = "new" /\ events' = batch /\ batch' = <<>>
  /\ phase' = IF mode = "versioned" THEN "archive" ELSE "done"
  /\ UNCHANGED mode

Archive ==
  /\ phase = "archive"
  /\ events' = Append(events, "oldArchived") /\ phase' = "done"
  /\ UNCHANGED <<live, batch, mode>>

Abort ==
  /\ phase \in {"start", "delete", "finalize"}
  /\ phase' = "aborted" /\ batch' = <<>>
  /\ UNCHANGED <<live, events, mode>>

Next == StageDelete \/ StageFinalize \/ Commit \/ Archive \/ Abort
        \/ (phase \in {"done", "aborted"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

AtomicPublication ==
  /\ (phase \in {"start", "delete", "finalize", "aborted"}) =>
      (events = <<>> /\ live # "new")
  /\ (phase \in {"archive", "done"}) => live = "new"
  /\ (phase \in {"done", "aborted"}) => batch = <<>>

EventOrder ==
  phase = "done" =>
    CASE mode = "replace" -> events = <<"oldDeleted", "newFinalized">>
      [] mode = "versioned" -> events = <<"newFinalized", "oldArchived">>
      [] OTHER -> events = <<"newFinalized">>

=============================================================================
