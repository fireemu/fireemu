--------------------------- MODULE WorldShardQueue ---------------------------
EXTENDS Naturals
CONSTANTS NoRecheck, LateArm, Capacity, EarlyJoin
VARIABLES sent, queued, replies, pc, armed, token, joined
vars == <<sent, queued, replies, pc, armed, token, joined>>

\* A bounded burst ending in shutdown. Publication and the sender exchange
\* linearize as one action: a claimed notification counts as a token even
\* while the OS signal is in flight. Tokens can coalesce.
Init == /\ sent = 0 /\ queued = 0 /\ replies = 0
        /\ pc = "run" /\ armed = FALSE /\ token = FALSE /\ joined = FALSE
Send == /\ sent < 3
        /\ sent' = sent + 1 /\ queued' = queued + 1
        /\ token' = (armed \/ token) /\ armed' = FALSE
        /\ UNCHANGED <<replies, pc, joined>>
Drain == /\ pc = "run" /\ queued > 0
         /\ queued' = queued - 1 /\ replies' = replies + 1
         /\ pc' = IF sent = 3 /\ queued = 1 THEN "done" ELSE "run"
         /\ UNCHANGED <<sent, armed, token, joined>>
Prepare == /\ pc = "run" /\ queued = 0
           /\ pc' = IF LateArm THEN "check" ELSE "arm"
           /\ UNCHANGED <<sent, queued, replies, armed, token, joined>>
Arm == /\ pc = "arm" /\ armed' = TRUE
       /\ pc' = IF LateArm \/ NoRecheck THEN "sleep" ELSE "check"
       /\ UNCHANGED <<sent, queued, replies, token, joined>>
Check == /\ pc = "check"
         /\ pc' = IF queued > 0 THEN "return" ELSE IF LateArm THEN "arm" ELSE "sleep"
         /\ UNCHANGED <<sent, queued, replies, armed, token, joined>>
Wake == /\ (pc = "return" \/ (pc = "sleep" /\ token))
        /\ pc' = "run" /\ armed' = FALSE /\ token' = FALSE
        /\ UNCHANGED <<sent, queued, replies, joined>>
Collect == /\ replies > 0 /\ joined = FALSE /\ replies' = replies - 1
           /\ UNCHANGED <<sent, queued, pc, armed, token, joined>>
Join == /\ pc = "done" /\ (EarlyJoin \/ replies = 0) /\ joined' = TRUE
        /\ UNCHANGED <<sent, queued, replies, pc, armed, token>>
Next == Send \/ Drain \/ Prepare \/ Arm \/ Check \/ Wake \/ Collect \/ Join
Spec == Init /\ [][Next]_vars

NeverFull == queued < Capacity /\ replies < Capacity
NoLostWakeup == pc = "sleep" /\ queued > 0 => token
JoinedAfterDrain == joined => pc = "done" /\ queued = 0 /\ replies = 0
=============================================================================
