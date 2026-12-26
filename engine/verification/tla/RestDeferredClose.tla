-------------------------- MODULE RestDeferredClose --------------------------
CONSTANT CheckClose
VARIABLES phase, deferred, borrowed, service
vars == <<phase, deferred, borrowed, service>>
Init == /\ phase = "pump" /\ deferred = FALSE
        /\ borrowed \in BOOLEAN /\ service \in {"firestore", "storage"}
Pump == /\ phase = "pump" /\ phase' = "return"
        /\ deferred' \in BOOLEAN /\ UNCHANGED <<borrowed, service>>
Return == /\ phase = "return"
          /\ phase' = IF deferred /\ CheckClose THEN (IF borrowed THEN "release" ELSE "closed")
                      ELSE IF service = "firestore" THEN "settle" ELSE "send"
          /\ UNCHANGED <<deferred, borrowed, service>>
Release == /\ phase = "release" /\ phase' = "closed" /\ borrowed' = FALSE
           /\ UNCHANGED <<deferred, service>>
Advance == /\ phase \in {"settle", "send"}
           /\ phase' = IF phase = "settle" THEN "send" ELSE "nextFrame"
           /\ UNCHANGED <<deferred, borrowed, service>>
Next == Pump \/ Return \/ Release \/ Advance \/ (phase \in {"closed", "nextFrame"} /\ UNCHANGED vars)
NoDispatchAfterClose == deferred => phase \notin {"settle", "send", "nextFrame"}
NoBorrowedClose == phase = "closed" => ~borrowed
=============================================================================
