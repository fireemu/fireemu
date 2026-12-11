------------------------- MODULE StorageHttpBodyBudget -------------------------
EXTENDS Naturals

CONSTANT Fault
Clients == 1..2
VARIABLES charge, bytes, phase
vars == <<charge, bytes, phase>>

Init ==
  /\ charge = [c \in Clients |-> 0]
  /\ bytes = [c \in Clients |-> 0]
  /\ phase = [c \in Clients |-> "active"]

Receive(c) ==
  /\ phase[c] = "active"
  /\ bytes[c] < 1
  /\ IF charge[1] + charge[2] + 1 <= 1
     THEN /\ bytes' = [bytes EXCEPT ![c] = 1]
          /\ charge' = IF Fault = "skip_progress" THEN charge ELSE [charge EXCEPT ![c] = 1]
          /\ UNCHANGED phase
     ELSE /\ phase' = [phase EXCEPT ![c] = "refused"]
          /\ UNCHANGED <<charge, bytes>>

Release(c) ==
  /\ phase[c] \in {"active", "refused"}
  /\ phase' = [phase EXCEPT ![c] = "idle"]
  /\ bytes' = IF Fault = "retain" THEN bytes ELSE [bytes EXCEPT ![c] = 0]
  /\ charge' = [charge EXCEPT ![c] = 0]

Reuse(c) ==
  /\ phase[c] = "idle"
  /\ phase' = [phase EXCEPT ![c] = "active"]
  /\ UNCHANGED <<charge, bytes>>

RejectGrowth(c) ==
  /\ phase[c] = "active" /\ charge[c] > 0
  /\ phase' = [phase EXCEPT ![c] = "refused"]
  /\ UNCHANGED <<charge, bytes>>

Next == \E c \in Clients: Receive(c) \/ RejectGrowth(c) \/ Release(c) \/ Reuse(c)
Spec == Init /\ [][Next]_vars

AggregateBound == charge[1] + charge[2] <= 1
ReceivedPayloadOwned == \A c \in Clients: phase[c] = "active" => bytes[c] <= charge[c]
IdleBufferReleased == \A c \in Clients: phase[c] = "idle" => bytes[c] = 0 /\ charge[c] = 0
=============================================================================
