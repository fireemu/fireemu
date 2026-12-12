---------------------------- MODULE StorageUploadType ----------------------------
CONSTANT Mode
VARIABLES phase, request, observed, persisted, event
vars == <<phase, request, observed, persisted, event>>

Requests == [strict : BOOLEAN, route : {"media", "multipart", "resumable", "gcs"},
             declared : {"generic", "custom", "empty"}, txt : BOOLEAN, allow : BOOLEAN]

Infer == request.strict /\ request.route \in {"media", "multipart"}
         /\ request.declared = "generic" /\ request.txt
Resolved == IF Infer THEN "text" ELSE request.declared

Init ==
  /\ phase = "received"
  /\ request \in Requests
  /\ (request.declared = "empty" => request.route # "media")
  /\ observed = "unset"
  /\ persisted = "previous"
  /\ event = "none"

Check ==
  /\ phase = "received"
  /\ observed' = IF Mode = "late" THEN request.declared ELSE Resolved
  /\ phase' = "checked"
  /\ UNCHANGED <<request, persisted, event>>

Commit ==
  /\ phase = "checked"
  /\ IF request.allow
     THEN /\ persisted' = IF Mode = "lost" /\ Resolved = "empty" THEN "generic" ELSE Resolved
          /\ event' = IF Mode = "stale" THEN request.declared ELSE persisted'
     ELSE UNCHANGED <<persisted, event>>
  /\ phase' = "finished"
  /\ UNCHANGED <<request, observed>>

Next == Check \/ Commit \/ (phase = "finished" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
RuleInput == phase # "received" => observed = Resolved
StoredType == phase = "finished" /\ request.allow => persisted = observed
FinalizedType == phase = "finished" /\ request.allow => event = persisted
NoSideEffects == phase # "finished" \/ ~request.allow => persisted = "previous" /\ event = "none"
=================================================================================
