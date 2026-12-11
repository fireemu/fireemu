----------------------------- MODULE AppCheckScopedReset -----------------------------
EXTENDS Naturals

CONSTANT Fault
Projects == {"default", "named", "unassigned"}
VARIABLES issuer, ready, phase, ring, epochs, dynamic
vars == <<issuer, ready, phase, ring, epochs, dynamic>>
Affected == IF issuer = "default" THEN {"default", "unassigned"} ELSE {"named"}

Init ==
  /\ issuer \in {"default", "named"}
  /\ ready \in BOOLEAN
  /\ phase = "received"
  /\ ring = [p \in Projects |-> 1]
  /\ epochs = [p \in Projects |-> 1]
  /\ dynamic = [p \in Projects |-> TRUE]

Stage ==
  /\ phase = "received"
  /\ phase' = IF ready THEN "prepared" ELSE "refused"
  /\ ring' = IF Fault = "early" THEN [p \in Projects |-> IF p \in Affected THEN 0 ELSE ring[p]] ELSE ring
  /\ UNCHANGED <<issuer, ready, epochs, dynamic>>

Publish ==
  /\ phase = "prepared"
  /\ phase' = "published"
  /\ ring' = [p \in Projects |-> IF p \in Affected \/ Fault = "foreign" THEN 0 ELSE ring[p]]
  /\ epochs' = [p \in Projects |-> IF p \in Affected \/ Fault = "foreign" THEN epochs[p] + 1 ELSE epochs[p]]
  /\ UNCHANGED <<issuer, ready, dynamic>>

Done == phase \in {"published", "refused"} /\ UNCHANGED vars
Next == Stage \/ Publish \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Stage) /\ WF_vars(Publish)

AtomicReset ==
  \A p \in Affected :
    IF phase = "published" THEN ring[p] = 0 /\ epochs[p] = 2
    ELSE ring[p] = 1 /\ epochs[p] = 1

OtherProjectsUnchanged == \A p \in Projects \ Affected : ring[p] = 1 /\ epochs[p] = 1
RegisteredTokensPreserved == \A p \in Projects : dynamic[p]
Completes == <>(phase \in {"published", "refused"})
=============================================================================
