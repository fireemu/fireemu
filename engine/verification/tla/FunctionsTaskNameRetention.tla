----------------- MODULE FunctionsTaskNameRetention -----------------
EXTENDS Integers

CONSTANTS Names, LongNames, Window, MaxTime, IgnoreLong, BlockAtExpiry
VARIABLES active, finished, time
vars == <<active, finished, time>>

Init ==
  /\ active = {}
  /\ finished = [name \in Names |-> -1]
  /\ time = 0

Retained(name) == finished[name] >= 0 /\ time - finished[name] < Window

Admit(name) ==
  /\ name \notin active
  /\ (~Retained(name) \/ (IgnoreLong /\ name \in LongNames))
  /\ (~BlockAtExpiry \/ finished[name] < 0 \/ time - finished[name] # Window)
  /\ active' = active \cup {name}
  /\ UNCHANGED <<finished, time>>

Finish(name) ==
  /\ name \in active
  /\ active' = active \ {name}
  /\ finished' = [finished EXCEPT ![name] = time]
  /\ UNCHANGED time

Tick ==
  /\ time < MaxTime
  /\ time' = time + 1
  /\ UNCHANGED <<active, finished>>

Idle == UNCHANGED vars
Spec == Init /\ [][Tick \/ (\E name \in Names : Admit(name) \/ Finish(name)) \/ Idle]_vars
NoRetainedReuse == \A name \in active : ~Retained(name)
FreeNameCanBeAdmitted == \A name \in Names \ active : ~Retained(name) => ENABLED Admit(name)
====================================================================
