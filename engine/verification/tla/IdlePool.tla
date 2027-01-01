---- MODULE IdlePool ----
EXTENDS Integers, FiniteSets
CONSTANTS Leak, DoubleDec
VARIABLES live, listeners, closing, count, high
vars == <<live, listeners, closing, count, high>>
Slots == 1..3
Top(s) == CHOOSE h \in 0..3 : (h = 0 \/ h \in s) /\ s \subseteq 1..h
Init == live = {} /\ listeners = {} /\ closing = {} /\ count = 0 /\ high = 0
Next == \E i \in Slots :
  \/ /\ i \notin live /\ 1..(i-1) \subseteq live
     /\ live' = live \cup {i} /\ high' = Top(live')
     /\ UNCHANGED <<listeners, closing, count>>
  \/ /\ i \in live \ (listeners \cup closing)
     /\ listeners' = listeners \cup {i} /\ count' = count + 1
     /\ UNCHANGED <<live, closing, high>>
  \/ /\ i \in listeners
     /\ listeners' = listeners \ {i} /\ closing' = closing \cup {i}
     /\ count' = count - 1
     /\ UNCHANGED <<live, high>>
  \/ /\ i \in closing
     /\ closing' = closing \ {i}
     /\ count' = IF DoubleDec THEN count - 1 ELSE count
     /\ UNCHANGED <<live, listeners, high>>
  \/ /\ i \in live /\ live' = live \ {i} /\ high' = Top(live')
     /\ listeners' = listeners \ {i} /\ closing' = closing \ {i}
     /\ count' = count - (IF i \in listeners /\ ~Leak THEN 1 ELSE 0)
                       - (IF i \in closing /\ DoubleDec THEN 1 ELSE 0)
Spec == Init /\ [][Next]_vars
Exact == high = Top(live) /\ listeners \subseteq live /\ closing \subseteq live
         /\ listeners \cap closing = {} /\ count = Cardinality(listeners)
====
