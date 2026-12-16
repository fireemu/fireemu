-------------------------- MODULE HttpPipelineEof --------------------------
EXTENDS Naturals, Sequences
VARIABLES pending, sent, phase, tail
vars == <<pending, sent, phase, tail>>

\* The peer has sent FIN. Each complete request can create another delivery barrier.
Init == /\ pending \in 1..4
        /\ sent = 0
        /\ phase = "dispatch"
        /\ tail \in BOOLEAN

Dispatch == /\ phase = "dispatch"
            /\ phase' = IF pending > 0 THEN "flush" ELSE "closed"
            /\ UNCHANGED <<pending, sent, tail>>
Flush == /\ phase = "flush"
         /\ pending' = pending - 1
         /\ sent' = sent + 1
         /\ phase' = IF pending > 1 \/ tail THEN "dispatch" ELSE "closed"
         /\ UNCHANGED tail
Next == Dispatch \/ Flush \/ (phase = "closed" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
NoLoss == phase = "closed" => pending = 0
Terminates == <> (phase = "closed")
=============================================================================
