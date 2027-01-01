---- MODULE IdlePool ----
EXTENDS Naturals, FiniteSets
CONSTANT Leak
VARIABLES live, listeners, count, high
vars == <<live, listeners, count, high>>
Slots == 1..3
Top(s) == CHOOSE h \in 0..3 : (h = 0 \/ h \in s) /\ s \subseteq 1..h
Init == live = {} /\ listeners = {} /\ count = 0 /\ high = 0
Next == \E i \in Slots :
  \/ /\ i \notin live /\ 1..(i-1) \subseteq live
     /\ live' = live \cup {i} /\ high' = Top(live')
     /\ UNCHANGED <<listeners, count>>
  \/ /\ i \in live \ listeners
     /\ listeners' = listeners \cup {i} /\ count' = count + 1
     /\ UNCHANGED <<live, high>>
  \/ /\ i \in live /\ live' = live \ {i} /\ high' = Top(live')
     /\ listeners' = listeners \ {i}
     /\ count' = IF i \in listeners /\ ~Leak THEN count - 1 ELSE count
Spec == Init /\ [][Next]_vars
Exact == high = Top(live) /\ listeners \subseteq live /\ count = Cardinality(listeners)
====
