---- MODULE StorageNamedSnapshotOwnership ----
EXTENDS FiniteSets

CONSTANT RetainForeign
Owners == {"owned", "foreign"}
VARIABLES live, captured, registered
vars == <<live, captured, registered>>

Init ==
  /\ live = {}
  /\ captured = {}
  /\ registered = TRUE

Write(owner) ==
  /\ (owner = "owned" => registered)
  /\ live' = live \cup {owner}
  /\ UNCHANGED <<captured, registered>>

DeleteObject(owner) ==
  /\ live' = live \ {owner}
  /\ UNCHANGED <<captured, registered>>

Capture(success) ==
  /\ registered
  /\ captured' = IF ~success THEN captured
                  ELSE IF RetainForeign THEN live
                  ELSE live \cap {"owned"}
  /\ UNCHANGED <<live, registered>>

Restore ==
  /\ registered
  /\ live' = (live \ {"owned"}) \cup (captured \cap {"owned"})
  /\ UNCHANGED <<captured, registered>>

Drop ==
  /\ captured' = {}
  /\ UNCHANGED <<live, registered>>

DeleteSession ==
  /\ registered
  /\ registered' = FALSE
  /\ live' = live \ {"owned"}
  /\ captured' = {}

CreateSession ==
  /\ ~registered
  /\ registered' = TRUE
  /\ UNCHANGED <<live, captured>>

Next ==
  (\E owner \in Owners: Write(owner) \/ DeleteObject(owner))
  \/ (\E success \in BOOLEAN: Capture(success))
  \/ Restore \/ Drop \/ DeleteSession \/ CreateSession
Spec == Init /\ [][Next]_vars

PhysicalFiles == live \cup captured
ForeignReleased == ("foreign" \notin live) => ("foreign" \notin PhysicalFiles)
ScopedCapture == captured \subseteq {"owned"}
SessionDeletionReleases == ~registered => ("owned" \notin PhysicalFiles)
====
