-------------------- MODULE FirestoreRestMaskAdmission --------------------
EXTENDS Naturals

CONSTANT Variant
VARIABLES writes, at, phase, published, transaction
vars == <<writes, at, phase, published, transaction>>

Rows == 1..3
Faults == {"decoded", "badPath", "maskOnDelete", "maskOnVerify"}

Init == /\ writes \in [Rows -> Faults]
        /\ at = 1
        /\ phase = "admit"
        /\ published = {}
        /\ transaction \in {"none", "open"}

Admit == /\ phase = "admit"
         /\ writes[at] = "decoded"
         /\ phase' = IF at = 3 THEN "ready" ELSE phase
         /\ at' = IF at = 3 THEN at ELSE at + 1
         /\ published' = IF Variant = "early" THEN published \cup {at} ELSE published
         /\ UNCHANGED <<writes, transaction>>

Reject == /\ phase = "admit"
          /\ writes[at] # "decoded"
          /\ phase' = "refused"
          /\ transaction' = IF Variant = "close" /\ transaction = "open" THEN "closed" ELSE transaction
          /\ UNCHANGED <<writes, at, published>>

Commit == /\ phase = "ready"
          /\ phase' = "done"
          /\ published' = Rows
          /\ transaction' = IF transaction = "open" THEN "closed" ELSE transaction
          /\ UNCHANGED <<writes, at>>

Retry == /\ phase = "refused"
         /\ transaction = "open"
         /\ phase' = "admit"
         /\ writes' = [i \in Rows |-> "decoded"]
         /\ at' = 1
         /\ UNCHANGED <<published, transaction>>

Next == Admit \/ Reject \/ Commit \/ Retry \/ (phase \in {"done", "refused"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

AtomicPublication == published = IF phase = "done" THEN Rows ELSE {}
RefusalKeepsTransaction == phase = "refused" => transaction # "closed"
NoMalformedCommit == phase = "done" => \A i \in Rows : writes[i] = "decoded"
=============================================================================
