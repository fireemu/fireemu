------------------------- MODULE StorageGcsUploadEvents -------------------------
EXTENDS Sequences

CONSTANT SplitPublish
VARIABLES live, version, events, batch, phase, mode
vars == <<live, version, events, batch, phase, mode>>

Init ==
  /\ mode \in {"new", "replace", "versioned"}
  /\ live = IF mode = "new" THEN "none" ELSE "old"
  /\ version = "none"
  /\ events = <<>>
  /\ batch = <<>>
  /\ phase = "start"

StageDelete ==
  /\ phase = "start" /\ mode = "replace"
  /\ batch' = <<"oldDeleted">> /\ phase' = "delete"
  /\ UNCHANGED <<live, version, events, mode>>

StageFinalize ==
  /\ IF mode = "replace" THEN phase = "delete" ELSE phase = "start"
  /\ batch' = Append(batch, "newFinalized")
  /\ phase' = "finalize"
  /\ UNCHANGED <<live, version, events, mode>>

StageArchive ==
  /\ mode = "versioned" /\ phase = "finalize"
  /\ batch' = Append(batch, "oldArchived") /\ phase' = "archive"
  /\ UNCHANGED <<live, version, events, mode>>

WriteLive ==
  /\ IF mode = "versioned" THEN phase = "archive" ELSE phase = "finalize"
  /\ phase' = "liveWritten"
  /\ IF SplitPublish /\ mode = "versioned"
       THEN /\ live' = "new" /\ events' = <<"newFinalized">>
       ELSE UNCHANGED <<live, events>>
  /\ UNCHANGED <<version, batch, mode>>

WriteVersion ==
  /\ mode = "versioned" /\ phase = "liveWritten"
  /\ phase' = "versionWritten"
  /\ UNCHANGED <<live, version, events, batch, mode>>

Commit ==
  /\ IF mode = "versioned" THEN phase = "versionWritten" ELSE phase = "liveWritten"
  /\ live' = "new"
  /\ version' = IF mode = "versioned" THEN "old" ELSE "none"
  /\ events' = batch /\ batch' = <<>> /\ phase' = "done"
  /\ UNCHANGED mode

Abort ==
  /\ phase \in {"start", "delete", "finalize", "archive", "liveWritten", "versionWritten"}
  /\ phase' = "aborted" /\ batch' = <<>>
  /\ UNCHANGED <<live, version, events, mode>>

Next == StageDelete \/ StageFinalize \/ StageArchive \/ WriteLive \/ WriteVersion \/ Commit \/ Abort
        \/ (phase \in {"done", "aborted"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

AtomicPublication ==
  /\ (phase # "done") => (events = <<>> /\ live # "new" /\ version = "none")
  /\ (phase = "done") => (live = "new" /\ (version = "old") = (mode = "versioned"))
  /\ (phase \in {"done", "aborted"}) => batch = <<>>

EventOrder ==
  phase = "done" =>
    CASE mode = "replace" -> events = <<"oldDeleted", "newFinalized">>
      [] mode = "versioned" -> events = <<"newFinalized", "oldArchived">>
      [] OTHER -> events = <<"newFinalized">>

=============================================================================
