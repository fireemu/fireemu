------------------------ MODULE FirestoreRealtime ------------------------
CONSTANT StaleAdmission
VARIABLES profile, enabled, active, expected
vars == <<profile, enabled, active, expected>>

Streams == {"grpc", "webchannel"}
Init ==
    /\ profile \in {"strict", "productionExact", "emulator"}
    /\ enabled \in BOOLEAN
    /\ active = {}
    /\ expected = {}

\* A toggle affects the next bind only. Existing streams retain their grants.
Toggle ==
    /\ enabled' = ~enabled
    /\ UNCHANGED <<profile, active, expected>>

Bind(s) ==
    /\ s \notin active
    /\ LET allowed == enabled \/ profile = "emulator"
           reused == StaleAdmission /\ active # {}
       IN /\ active' = IF allowed \/ reused THEN active \cup {s} ELSE active
          /\ expected' = IF profile # "emulator" /\ ~enabled THEN expected ELSE expected \cup {s}
    /\ UNCHANGED <<enabled, profile>>

Close(s) ==
    /\ s \in active
    /\ active' = active \ {s}
    /\ expected' = expected \ {s}
    /\ UNCHANGED <<enabled, profile>>

Next == Toggle \/ \E s \in Streams : Bind(s) \/ Close(s)
Spec == Init /\ [][Next]_vars
Admission == active = expected
=============================================================================
