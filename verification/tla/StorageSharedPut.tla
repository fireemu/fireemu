--------------------------- MODULE StorageSharedPut ---------------------------
EXTENDS Naturals, Sequences

CONSTANT LegacyUpload
VARIABLES shared, attached, outcome, phase, handler, generation, meta, body, events
vars == <<shared, attached, outcome, phase, handler, generation, meta, body, events>>

\* The path has already been classified as a named GCS JSON object PUT.
Init ==
  /\ shared \in BOOLEAN
  /\ attached \in BOOLEAN
  /\ outcome \in {"accepted", "missing", "invalid", "precondition"}
  /\ phase = "received" /\ handler = "none"
  /\ generation = IF outcome = "missing" THEN 0 ELSE 1
  /\ meta = generation /\ body = IF generation = 0 THEN "absent" ELSE "original"
  /\ events = <<>>

Route ==
  /\ phase = "received" /\ phase' = "routed"
  /\ handler' = IF shared /\ ~attached /\ LegacyUpload THEN "upload" ELSE "metadata"
  /\ UNCHANGED <<shared, attached, outcome, generation, meta, body, events>>

Apply ==
  /\ phase = "routed" /\ phase' = "done"
  /\ UNCHANGED <<shared, attached, outcome, handler>>
  /\ IF handler = "upload"
     THEN /\ generation' = generation + 1 /\ meta' = 1 /\ body' = "json"
          /\ events' = IF generation = 0 THEN <<"finalized">> ELSE <<"deleted", "finalized">>
     ELSE IF outcome = "accepted"
          THEN /\ UNCHANGED <<generation, body>>
               /\ meta' = meta + 1 /\ events' = <<"metadataUpdated">>
          ELSE UNCHANGED <<generation, meta, body, events>>

Next == Route \/ Apply \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
PreservesObject ==
  /\ generation = (IF outcome = "missing" THEN 0 ELSE 1)
  /\ body = (IF outcome = "missing" THEN "absent" ELSE "original")
Publication ==
  IF phase = "done" /\ outcome = "accepted"
  THEN meta = 2 /\ events = <<"metadataUpdated">>
  ELSE meta = generation /\ events = <<>>
=============================================================================
