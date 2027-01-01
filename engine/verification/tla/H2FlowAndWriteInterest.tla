---- MODULE H2FlowAndWriteInterest ----
EXTENDS Naturals
CONSTANTS DropArm, SkipEmptyWbufFlush
VARIABLES pending, backlog, armed, recvWin, consumed
vars == <<pending, backlog, armed, recvWin, consumed>>
MaxWin == 4
Threshold == 2
Init == pending = 0 /\ backlog = 0 /\ armed = FALSE /\ recvWin = MaxWin /\ consumed = 0
QueueAndFlush ==
  /\ backlog = 0 /\ pending = 0
  /\ \E rem \in 0..2, extra \in 0..2 :
       /\ pending' = rem
       /\ IF rem > 0 THEN
            /\ backlog' = extra
            /\ armed' = ~DropArm
          ELSE
            /\ backlog' = IF SkipEmptyWbufFlush THEN extra ELSE 0
            /\ armed' = FALSE
       /\ UNCHANGED <<recvWin, consumed>>
WritableEvent ==
  /\ armed
  /\ \E rem \in 0..2 :
       /\ pending' = rem
       /\ IF rem = 0 THEN
            /\ backlog' = 0
            /\ armed' = FALSE
          ELSE
            /\ backlog' = backlog
            /\ armed' = ~DropArm
       /\ UNCHANGED <<recvWin, consumed>>
RecvData ==
  /\ recvWin > 0
  /\ \E n \in 1..recvWin :
       LET c == consumed + n
           w == recvWin - n
       IN IF c >= Threshold THEN
            /\ recvWin' = w + c
            /\ consumed' = 0
          ELSE
            /\ recvWin' = w
            /\ consumed' = c
  /\ UNCHANGED <<pending, backlog, armed>>
Next == QueueAndFlush \/ WritableEvent \/ RecvData
Spec == Init /\ [][Next]_vars
Interest == (pending > 0 => armed) /\ (backlog > 0 => armed) /\ (recvWin > 0) /\ (recvWin + consumed = MaxWin)
====
