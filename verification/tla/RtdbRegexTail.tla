------------------------------ MODULE RtdbRegexTail ------------------------------
EXTENDS Naturals

CONSTANT Fault
VARIABLES accepting, root, prefix, tail, code, packedTail

States == 0..2
Initial == 0
Missing == 3
Root == 4
Target == States \cup {Missing}

\* Each input unit induces one partial function on the child's states.
Image(f, S) == {f[q] : q \in S} \ {Missing}
Source == IF code = Root THEN Initial ELSE code
Accepts == root \/ ((prefix \cup tail) \cap accepting # {})
PackedAccepts == Source \in accepting \/ (packedTail \cap accepting # {})

Init ==
  /\ accepting \in SUBSET States
  /\ root = (Initial \in accepting)
  /\ prefix = (IF root THEN {} ELSE {Initial})
  /\ tail = {}
  /\ code = (IF Initial \in accepting /\ Fault # "dropRoot" THEN Root ELSE Initial)
  /\ packedTail = {}

Next ==
  \E f \in [States -> Target] :
    /\ UNCHANGED accepting
    /\ root' = FALSE
    /\ prefix' = Image(f, IF root THEN {Initial} ELSE prefix)
    /\ tail' = Image(f, tail)
               \cup (IF root \/ (prefix \cap accepting # {}) THEN Image(f,{Initial}) ELSE {})
               \cup UNION {Image(f,{Initial}) : q \in tail \cap accepting}
    /\ code' = (IF Source = Missing THEN Missing ELSE f[Source])
    /\ packedTail' = Image(f, packedTail)
                     \cup (IF PackedAccepts /\ Fault # "skipRestart" THEN Image(f,{Initial}) ELSE {})

SameKey ==
  /\ root = (code = Root)
  /\ prefix = (IF code \in States THEN {code} ELSE {})
  /\ packedTail = tail
  /\ Accepts = PackedAccepts
================================================================================
