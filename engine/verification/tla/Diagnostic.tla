---- MODULE Diagnostic ----
EXTENDS Naturals
VARIABLES queue, full, factors, removed, flags
vars == <<queue, full, factors, removed, flags>>
All == {"phone", "totp"}
Init == /\ queue = 0 /\ full = FALSE /\ factors = All /\ removed = {} /\ flags = "blocking"
Log == /\ queue' = IF queue < 2 THEN queue + 1 ELSE queue
       /\ UNCHANGED <<full, factors, removed, flags>>
Forward == /\ queue > 0 /\ ~full /\ queue' = queue - 1
           /\ UNCHANGED <<full, factors, removed, flags>>
Withdraw(id) == /\ factors' = factors \ {id}
                /\ removed' = removed \cup {id}
                /\ UNCHANGED <<queue, full, flags>>
Next == Log \/ Forward \/ (\E id \in All : Withdraw(id))
        \/ (full' = ~full /\ UNCHANGED <<queue, factors, removed, flags>>)
Safe == /\ flags = "blocking" /\ queue \in 0..2 /\ factors = All \ removed
        /\ ENABLED Log /\ (\A id \in All : ENABLED Withdraw(id))
====
