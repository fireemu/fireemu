------------------------- MODULE StorageUploadMetadata -------------------------
CONSTANT Mode
VARIABLES request, phase, issued, error, saved
vars == <<request, phase, issued, error, saved>>

Requests == [gcs : BOOLEAN, json : {"missing", "null", "nonString", "empty", "text", "control"},
             header : {"absent", "nonText", "printable", "tab"}, customBad : BOOLEAN,
             laterBad : BOOLEAN, guardBad : BOOLEAN]

Init ==
  /\ request \in Requests
  /\ phase = "received"
  /\ issued = FALSE
  /\ error = "none"
  /\ saved = "previous"

\* Only a forwarded value and a missing JSON string can supply the GCS fallback.
Selected == IF request.json \in {"empty", "text", "control"} THEN request.json
            ELSE IF request.gcs /\ request.header \in {"printable", "tab"} THEN request.header ELSE "generic"

Start ==
  /\ phase = "received"
  /\ error' = IF request.customBad THEN "custom"
              ELSE IF Selected = "control" \/ (Selected = "tab" /\ Mode # "unchecked") THEN "type"
              ELSE IF request.laterBad THEN "other"
              ELSE IF request.guardBad THEN "guard"
              ELSE "none"
  /\ issued' = (error' = "none")
  /\ phase' = IF issued' THEN "active" ELSE "refused"
  /\ UNCHANGED <<request, saved>>

Finalize ==
  /\ phase = "active"
  /\ phase' = "finished"
  /\ saved' = Selected
  /\ UNCHANGED <<request, issued, error>>

Next == Start \/ Finalize \/ (phase \in {"refused", "finished"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

BadType == request.json = "control" \/
           (request.json \in {"missing", "null", "nonString"} /\ request.gcs /\ request.header = "tab")
Admission == phase # "received" =>
  /\ issued = ~(request.customBad \/ BadType \/ request.laterBad \/ request.guardBad)
  /\ (request.customBad => error = "custom")
  /\ (~request.customBad /\ BadType => error = "type")
  /\ (~request.customBad /\ ~BadType /\ request.laterBad => error = "other")
NoEarlyWrite == phase # "finished" => saved = "previous"
FinalType == phase = "finished" => issued /\ saved = Selected /\ saved \notin {"tab", "control"}
================================================================================
