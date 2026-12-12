--------------------------- MODULE RtdbIndexedRepeat ---------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES width, copies, accepts, consumed, prefix, tail
vars == <<width, copies, accepts, consumed, prefix, tail>>
limit == width * copies

\* A positive minimum and a nonnullable chain start in the first indexed copy.
Init ==
  /\ width \in 1..3
  /\ copies \in 1..3
  /\ accepts \in SUBSET (1..width)
  /\ width \in accepts
  /\ consumed = 0
  /\ prefix = {<<0, 0>>}
  /\ tail = {}

\* The input unit can match any set of rows. Keep the path spelling the longest word once per required copy.
Continue(hit) ==
  {<<p[1], p[2] + 1>> : p \in {q \in prefix : q[2] \in hit}}
Restart(hit) ==
  IF 0 \in hit /\ Fault # "missingCopy"
  THEN {<<p[1] + 1, 1>> : p \in {q \in prefix : q[2] \in accepts /\ q[1] + 1 < copies}}
  ELSE {}
EnterTail(hit) ==
  0 \in hit /\ (\E p \in prefix : p[2] \in accepts /\ p[1] + 1 = copies)
Step(hit) ==
  /\ consumed < limit + 2
  /\ (consumed < limit => consumed % width \in hit)
  /\ prefix' = Continue(hit) \cup Restart(hit)
               \cup (IF Fault = "tailRestart" /\ tail # {} /\ 0 \in hit THEN {<<0, 1>>} ELSE {})
  /\ tail' = {d + 1 : d \in tail \cap hit}
             \cup (IF EnterTail(hit) \/ (0 \in hit /\ tail \cap accepts # {}) THEN {1} ELSE {})
  /\ consumed' = consumed + 1
  /\ UNCHANGED <<width, copies, accepts>>

Next ==
  \/ \E hit \in SUBSET (0..(width - 1)) : Step(hit)
  \/ /\ consumed = limit + 2
     /\ UNCHANGED vars

Rank(p) == p[1] * width + p[2]
PrefixRanks ==
  /\ \A p \in prefix : consumed <= Rank(p) /\ Rank(p) <= limit
  /\ consumed <= limit => \E p \in prefix : Rank(p) = consumed
================================================================================
