--------------------------- MODULE StorageResumableSizeAbort ---------------------------
EXTENDS Naturals

CONSTANT Fault
Causes == {"declared", "cumulative", "budget", "allocation"}
VARIABLES cause, phase, bytes, object
vars == <<cause, phase, bytes, object>>

Init ==
  /\ cause \in Causes
  /\ phase = "receiving"
  /\ bytes = IF cause = "declared" THEN 0 ELSE 2
  /\ object = "absent"

Reject ==
  /\ phase = "receiving"
  /\ IF (cause = "cumulative" /\ Fault # "retain") \/ (cause = "declared" /\ Fault = "declare_aborts")
     THEN /\ phase' = "aborted"
          /\ bytes' = 0
     ELSE /\ phase' = "refused"
          /\ bytes' = bytes
  /\ UNCHANGED <<cause, object>>

Query ==
  /\ phase \in {"aborted", "refused"}
  /\ UNCHANGED vars

Retry ==
  /\ phase = "refused"
  /\ phase' = "stored"
  /\ bytes' = 0
  /\ object' = "committed"
  /\ UNCHANGED cause

Done == phase = "stored" /\ UNCHANGED vars
Next == Reject \/ Query \/ Retry \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Reject) /\ WF_vars(Retry)

DeclaredAndCapacityRetry ==
  cause # "cumulative" => phase # "aborted"

ObjectOverflowTerminal ==
  cause = "cumulative" /\ phase # "receiving" =>
    phase = "aborted" /\ bytes = 0 /\ object = "absent"

RefusalPreservesProgress ==
  phase = "refused" => bytes = (IF cause = "declared" THEN 0 ELSE 2)

Completes == <>(phase \in {"stored", "aborted"})
=============================================================================
