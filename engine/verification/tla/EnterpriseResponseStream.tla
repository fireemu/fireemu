---- MODULE EnterpriseResponseStream ----
EXTENDS Naturals, Sequences, TLC

\* One producer owns its cursor until completion or cancellation. Each batch has
\* two parts so that the model explores stalls and cancellation inside a frame.
CONSTANT Fault
VARIABLES phase, cursor, frame, parts, credit, connCredit, sent, released, sibling
vars == <<phase, cursor, frame, parts, credit, connCredit, sent, released, sibling>>
Init == /\ phase = "open" /\ cursor = 1 /\ frame = 0 /\ parts = 0
        /\ credit = 0 /\ connCredit = 0 /\ sent = <<>> /\ released = 0 /\ sibling = FALSE
Pull == /\ phase = "open" /\ frame = 0 /\ cursor <= 2 /\ credit > 0 /\ connCredit > 0
        /\ frame' = cursor /\ parts' = 2 /\ cursor' = cursor + 1
        /\ UNCHANGED <<phase, credit, connCredit, sent, released, sibling>>
Write == /\ phase = "open" /\ parts > 0 /\ (credit > 0 \/ Fault = "overdraw") /\ connCredit > 0
         /\ parts' = parts - 1 /\ frame' = IF parts = 1 THEN 0 ELSE frame
         /\ credit' = credit - 1 /\ connCredit' = connCredit - 1
         /\ sent' = Append(sent, frame) /\ UNCHANGED <<phase, cursor, released, sibling>>
End == /\ phase = "open" /\ frame = 0 /\ cursor = 3 /\ phase' = "ok"
       /\ released' = released + 1 /\ UNCHANGED <<cursor, frame, parts, credit, connCredit, sent, sibling>>
Cancel == /\ phase = "open" /\ phase' = "cancel" /\ released' = IF Fault = "leak" THEN released ELSE released + 1
          /\ frame' = 0 /\ parts' = 0 /\ UNCHANGED <<cursor, credit, connCredit, sent, sibling>>
Grant == /\ credit < 2 /\ credit' = credit + 1
         /\ UNCHANGED <<phase, cursor, frame, parts, connCredit, sent, released, sibling>>
ConnGrant == /\ connCredit < 2 /\ connCredit' = connCredit + 1
             /\ UNCHANGED <<phase, cursor, frame, parts, credit, sent, released, sibling>>
Sibling == /\ ~sibling /\ connCredit > 0 /\ connCredit' = connCredit - 1 /\ sibling' = TRUE
           /\ UNCHANGED <<phase, cursor, frame, parts, credit, sent, released>>
Next == Pull \/ Write \/ End \/ Cancel \/ Grant \/ ConnGrant \/ Sibling \/ UNCHANGED vars
SeqPrefix == sent = SubSeq(<<1,1,2,2>>, 1, Len(sent)) /\ Len(sent) <= 4
Ownership == /\ released = IF phase = "open" THEN 0 ELSE 1
             /\ (frame = 0) = (parts = 0)
             /\ phase # "open" => frame = 0
Windows == credit \in 0..2 /\ connCredit \in 0..2
Complete == phase = "ok" => sent = <<1,1,2,2>>
====
