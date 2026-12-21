--------------------- MODULE FunctionsTaskConcurrency ---------------------
EXTENDS Naturals, FiniteSets
CONSTANT IgnoreQueue
VARIABLE states
Tasks == {1,2,3,4}
Work == {1,2,3}
Init == states = [i \in Tasks |-> "pending"]
Active == {i \in Tasks : states[i] \in {"running", "waiting"}}
Start(i) ==
  /\ states[i] = "pending"
  /\ Cardinality(Active) < 3
  /\ (IgnoreQueue \/ i \notin Work \/ Cardinality(Active \cap Work) < 2)
  /\ states' = [states EXCEPT ![i] = "running"]
Retry(i) ==
  /\ states[i] = "running"
  /\ states' = [states EXCEPT ![i] = "waiting"]
Resume(i) ==
  /\ states[i] = "waiting"
  /\ states' = [states EXCEPT ![i] = "running"]
Retire(i) ==
  /\ states[i] \in {"waiting", "running"}
  /\ states' = [states EXCEPT ![i] = "done"]
Next == (\E i \in Tasks : Start(i) \/ Retry(i) \/ Resume(i) \/ Retire(i)) \/ UNCHANGED states
Spec == Init /\ [][Next]_states
CapacityBound == Cardinality(Active) <= 3 /\ Cardinality(Active \cap Work) <= 2
=============================================================================
