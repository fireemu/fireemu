---- MODULE H2FlowAndWriteInterest ----
EXTENDS Naturals
CONSTANT DropArm
VARIABLES pending, armed
vars == <<pending, armed>>
Init == pending = 0 /\ armed = FALSE
Write == /\ pending = 0 \/ armed
         /\ \E remaining \in 0..2 :
              /\ pending' = remaining
              /\ armed' = (remaining > 0 /\ ~DropArm)
Spec == Init /\ [][Write]_vars
Interest == armed = (pending > 0)
====
