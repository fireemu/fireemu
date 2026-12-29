---- MODULE FirestoreTxModes ----
CONSTANT Lock, Validate
VARIABLES optimistic, reader, writer
vars == <<optimistic, reader, writer>>
Init == /\ optimistic \in BOOLEAN /\ reader = "read" /\ writer = "pending"
Write == /\ reader = "read" /\ writer = "pending"
         /\ writer' = IF Lock /\ ~optimistic THEN "blocked" ELSE "changed"
         /\ UNCHANGED <<optimistic, reader>>
Commit == /\ reader = "read"
          /\ reader' = IF Validate /\ writer = "changed" THEN "aborted" ELSE "committed"
          /\ UNCHANGED <<optimistic, writer>>
Next == Write \/ Commit \/ (reader # "read" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Isolation == /\ (writer = "changed" => optimistic /\ reader # "committed")
             /\ (writer = "blocked" => ~optimistic)
====
