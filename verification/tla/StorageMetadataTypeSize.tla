-------------------------- MODULE StorageMetadataTypeSize --------------------------
EXTENDS Naturals
CONSTANT Mode
VARIABLES request, phase, accepted, issued, finalized, saved, observed
vars == <<request, phase, accepted, issued, finalized, saved, observed>>

\* A checksum mismatch only becomes visible on finalization. Invalid JSON header values must fail before a URL is issued.
Requests == {r \in [length : {0, 1, 255, 256, 257, 4096}, clean : BOOLEAN, session : BOOLEAN, mismatch : BOOLEAN] :
             r.mismatch => r.session}
Init ==
  /\ request \in Requests
  /\ phase = "received"
  /\ accepted = FALSE
  /\ issued = FALSE
  /\ finalized = FALSE
  /\ saved = "previous"
  /\ observed = "unread"

Validate ==
  /\ phase = "received"
  /\ accepted' = (request.clean /\ (Mode # "limit" \/ request.length <= 255))
  /\ issued' = (request.session /\ (accepted' \/ Mode = "late"))
  /\ phase' = IF issued' THEN "staged" ELSE "checked"
  /\ UNCHANGED <<request, finalized, saved, observed>>

Finalize ==
  /\ phase = "staged"
  /\ finalized' = TRUE
  /\ phase' = "checked"
  /\ UNCHANGED <<request, accepted, issued, saved, observed>>

Publish ==
  /\ phase = "checked"
  /\ phase' = "published"
  /\ saved' = IF ~accepted \/ request.mismatch THEN saved
              ELSE IF Mode = "crop" /\ request.length > 255 THEN 255 ELSE request.length
  /\ UNCHANGED <<request, accepted, issued, finalized, observed>>

Read ==
  /\ phase \in {"published", "read"}
  /\ phase' = "read"
  /\ observed' = saved
  /\ UNCHANGED <<request, accepted, issued, finalized, saved>>

Next == Validate \/ Finalize \/ Publish \/ Read
Spec == Init /\ [][Next]_vars
Admission == phase # "received" => accepted = request.clean
StartAdmission ==
  /\ issued = (request.session /\ accepted)
  /\ finalized = (issued /\ phase # "staged")
NoEarlyWrite == phase \notin {"published", "read"} \/ ~request.clean \/ request.mismatch => saved = "previous"
Readback == phase = "read" => observed = IF request.clean /\ ~request.mismatch THEN request.length ELSE "previous"
=================================================================================
