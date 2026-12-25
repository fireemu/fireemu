---------------- MODULE UiForwardSegments ----------------
EXTENDS Naturals, Sequences
CONSTANT RejectDouble
VARIABLES segment, code, rejected
vars == <<segment, code, rejected>>

Init == /\ segment = <<>>
        /\ code = 0
        /\ rejected = FALSE

Bad == segment \in {<<".">>, <<".", ".">>}
Stop == code = 1 \/ (RejectDouble /\ code = 2)

Next == \/ /\ ~rejected
           /\ Len(segment) < 5
           /\ \E c \in {".", "x"} :
                 /\ segment' = Append(segment, c)
                 /\ code' = IF c = "." /\ code < 3 THEN code + 1 ELSE 3
           /\ UNCHANGED rejected
        \/ /\ ~rejected
           /\ rejected' = Stop
           /\ code' = 0
           /\ segment' = <<>>
        \/ /\ rejected
           /\ UNCHANGED vars

Spec == Init /\ [][Next]_vars
TypeOK == code \in 0..3 /\ rejected \in BOOLEAN
SegmentPolicy == Stop = Bad
=========================================================
