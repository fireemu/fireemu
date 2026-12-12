---------------------------- MODULE ListenRefresh ----------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Overbook, Reorder, Leak
VARIABLES produced, pending, current, received, stopped, charge
vars == <<produced, pending, current, received, stopped, charge>>
Clients == 1..2
Busy == {i \in Clients : current[i] # 0}

Init ==
  /\ produced = [i \in Clients |-> 0]
  /\ pending = [i \in Clients |-> <<>>]
  /\ current = [i \in Clients |-> 0]
  /\ received = [i \in Clients |-> <<>>]
  /\ charge = [i \in Clients |-> 0]
  /\ stopped = {}

\* Each numbered frame stands for a complete document update or its trailing boundary.
Publish(i) ==
  /\ i \notin stopped /\ produced[i] < 3
  /\ produced' = [produced EXCEPT ![i] = @ + 1]
  /\ pending' = [pending EXCEPT ![i] = IF Reorder THEN <<produced'[i]>> \o @ ELSE Append(@, produced'[i])]
  /\ charge' = [charge EXCEPT ![i] = @ + 1]
  /\ UNCHANGED <<current, received, stopped>>

\* One unit of shared credit. The owning file is released on its final read.
Pull(i) ==
  /\ i \notin stopped /\ current[i] = 0 /\ pending[i] # <<>>
  /\ Overbook \/ Busy = {}
  /\ current' = [current EXCEPT ![i] = Head(pending[i])]
  /\ pending' = [pending EXCEPT ![i] = Tail(@)]
  /\ charge' = [charge EXCEPT ![i] = IF pending'[i] = <<>> THEN 0 ELSE @]
  /\ UNCHANGED <<produced, received, stopped>>

Drain(i) ==
  /\ current[i] # 0
  /\ received' = [received EXCEPT ![i] = Append(@, current[i])]
  /\ current' = [current EXCEPT ![i] = 0]
  /\ UNCHANGED <<produced, pending, stopped, charge>>

Cancel(i) ==
  /\ i \notin stopped
  /\ stopped' = stopped \cup {i}
  /\ current' = [current EXCEPT ![i] = 0]
  /\ pending' = [pending EXCEPT ![i] = <<>>]
  /\ charge' = [charge EXCEPT ![i] = IF Leak THEN @ ELSE 0]
  /\ UNCHANGED <<produced, received>>

Next == (\E i \in Clients : Publish(i) \/ Pull(i) \/ Drain(i) \/ Cancel(i))
        \/ (stopped = Clients /\ UNCHANGED vars)

Credit == Cardinality(Busy) <= 1
Retained == \A i \in Clients : /\ (charge[i] = 0) = (pending[i] = <<>>)
                               /\ Len(pending[i]) <= charge[i] /\ charge[i] <= produced[i]
Ordered == \A i \in Clients :
  LET all == received[i] \o (IF current[i] = 0 THEN <<>> ELSE <<current[i]>>) \o pending[i]
  IN /\ i \notin stopped => Len(all) = produced[i]
     /\ \A j \in 1..Len(all) : all[j] = j
=============================================================================
