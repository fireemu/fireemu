-------------------------- MODULE StorageMetadataTypeSize --------------------------
EXTENDS Naturals
CONSTANT Mode
VARIABLES request, phase, accepted, saved, observed
vars == <<request, phase, accepted, saved, observed>>

\* Model the byte length of a type named in a JSON document. A missing field, null and HTTP header inputs are separate cases in the public tests.
Requests == [length : {0, 1, 255, 256, 257, 4096}, clean : BOOLEAN, session : BOOLEAN]
Init ==
  /\ request \in Requests
  /\ phase = "received"
  /\ accepted = FALSE
  /\ saved = "previous"
  /\ observed = "unread"

Stage ==
  /\ phase = "received"
  /\ phase' = IF request.session THEN "staged" ELSE "validate"
  /\ UNCHANGED <<request, accepted, saved, observed>>

Finalize ==
  /\ phase = "staged"
  /\ phase' = "validate"
  /\ UNCHANGED <<request, accepted, saved, observed>>

Validate ==
  /\ phase = "validate"
  /\ phase' = "checked"
  /\ accepted' = (request.clean /\ (Mode # "limit" \/ request.length <= 255))
  /\ UNCHANGED <<request, saved, observed>>

Publish ==
  /\ phase = "checked"
  /\ phase' = "published"
  /\ saved' = IF ~accepted THEN saved
              ELSE IF Mode = "crop" /\ request.length > 255 THEN 255 ELSE request.length
  /\ UNCHANGED <<request, accepted, observed>>

Read ==
  /\ phase \in {"published", "read"}
  /\ phase' = "read"
  /\ observed' = saved
  /\ UNCHANGED <<request, accepted, saved>>

Next == Stage \/ Finalize \/ Validate \/ Publish \/ Read
Spec == Init /\ [][Next]_vars
Admission == phase \in {"checked", "published", "read"} => accepted = request.clean
NoEarlyWrite == phase \notin {"published", "read"} \/ ~request.clean => saved = "previous"
Readback == phase = "read" => observed = IF request.clean THEN request.length ELSE "previous"
=================================================================================
