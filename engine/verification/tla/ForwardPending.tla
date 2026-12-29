---- MODULE ForwardPending ----
EXTENDS Naturals
CONSTANT IgnorePending, Reenter, SkipRetry
VARIABLES pending, full, busy, cooling, sent, duplicate, idle, missed
vars == <<pending, full, busy, cooling, sent, duplicate, idle, missed>>
Init == /\ pending = TRUE /\ full = TRUE /\ busy = FALSE /\ cooling = FALSE /\ sent = 0
        /\ duplicate = FALSE /\ idle = FALSE /\ missed = FALSE
Recover == /\ full /\ full' = FALSE
           /\ UNCHANGED <<pending, busy, cooling, sent, duplicate, idle, missed>>
Tick == /\ pending /\ ~busy /\ ~cooling
        /\ busy' = ~SkipRetry /\ missed' = SkipRetry /\ cooling' = TRUE
        /\ UNCHANGED <<pending, full, sent, duplicate, idle>>
Finish == /\ busy /\ busy' = FALSE /\ pending' = full
          /\ sent' = IF full THEN sent ELSE sent + 1
          /\ UNCHANGED <<full, cooling, duplicate, idle, missed>>
Wait == /\ cooling /\ cooling' = FALSE
        /\ UNCHANGED <<pending, full, busy, sent, duplicate, idle, missed>>
Nested == /\ busy /\ Reenter /\ duplicate' = TRUE
          /\ UNCHANGED <<pending, full, busy, cooling, sent, idle, missed>>
Observe == /\ idle' = (~pending \/ IgnorePending)
           /\ UNCHANGED <<pending, full, busy, cooling, sent, duplicate, missed>>
Next == Recover \/ Tick \/ Finish \/ Wait \/ Nested \/ Observe
Spec == Init /\ [][Next]_vars /\ WF_vars(Recover) /\ WF_vars(Tick)
        /\ WF_vars(Finish) /\ WF_vars(Wait) /\ WF_vars(Observe)
Sound == idle => ~pending
Once == ~duplicate /\ sent <= 1
Retry == ~missed
Settles == <> (idle /\ sent = 1)
====
