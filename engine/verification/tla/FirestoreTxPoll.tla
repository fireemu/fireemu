-------------------------- MODULE FirestoreTxPoll --------------------------
EXTENDS Naturals
CONSTANT RegisterWait
VARIABLES phase, wake, deadline
vars == <<phase, wake, deadline>>

\* Zero denotes an unbounded poll. A Write stream may already have a token deadline.
Init == /\ phase = "ready"
        /\ wake \in {0, 1, 3}
        /\ deadline \in {1, 2}

Hold == /\ phase = "ready"
        /\ phase' = "held"
        /\ wake' = IF RegisterWait /\ (wake = 0 \/ deadline < wake) THEN deadline ELSE wake
        /\ UNCHANGED deadline

\* An earlier token wake retries the still-contended request and registers it again.
Retry == /\ phase = "held" /\ wake > 0 /\ wake < deadline
         /\ wake' = deadline /\ UNCHANGED <<phase, deadline>>
Abort == /\ phase = "held" /\ wake = deadline
         /\ phase' = "aborted" /\ UNCHANGED <<wake, deadline>>
Rollback == /\ phase = "aborted" /\ phase' = "answered"
            /\ UNCHANGED <<wake, deadline>>
Next == Hold \/ Retry \/ Abort \/ Rollback \/ (phase = "answered" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
BoundedPoll == phase = "held" => wake > 0 /\ wake <= deadline
RollbackAnswered == <>(phase = "answered")
=============================================================================
