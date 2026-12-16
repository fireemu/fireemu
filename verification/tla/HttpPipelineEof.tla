-------------------------- MODULE HttpPipelineEof --------------------------
EXTENDS Naturals, Sequences
VARIABLES pending, sent, phase, tail
vars == <<pending, sent, phase, tail>>

\* The peer has sent FIN. Each complete request can create another delivery barrier.
Init == /\ pending \in 0..4
        /\ sent = 0
        /\ phase = "dispatch"
        /\ tail \in {"body", "head", "empty", "upgraded"}

Dispatch == /\ phase = "dispatch"
            /\ phase' = IF pending > 0 THEN "flush" ELSE IF tail = "body" THEN "badRequest" ELSE "closed"
            /\ UNCHANGED <<pending, sent, tail>>
Flush == /\ phase = "flush"
         /\ pending' = pending - 1
         /\ sent' = sent + 1
         /\ phase' = IF pending > 1 \/ tail # "empty" THEN "dispatch" ELSE "closed"
         /\ UNCHANGED tail
Reject == /\ phase = "badRequest"
          /\ phase' = "closed"
          /\ UNCHANGED <<pending, sent, tail>>
Next == Dispatch \/ Flush \/ Reject \/ (phase = "closed" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
NoLoss == /\ (phase = "closed" => pending = 0)
          /\ (phase = "badRequest" => pending = 0 /\ tail = "body")
RejectBody == tail = "body" => <> (phase = "badRequest")
Terminates == <> (phase = "closed")
=============================================================================
