---- MODULE PubSubKeepalive ----
EXTENDS Naturals
CONSTANT Fault
VARIABLES live, age, work, sentAfterClose
vars == <<live, age, work, sentAfterClose>>
Init == live = TRUE /\ age = 0 /\ work = TRUE /\ sentAfterClose = FALSE
Tick == live /\ age < 2 /\ age' = age + 1 /\ UNCHANGED <<live, work, sentAfterClose>>
Send == /\ age = 2 /\ (live \/ Fault = "late")
        /\ age' = 0 /\ sentAfterClose' = ~live /\ UNCHANGED <<live, work>>
Drain == work /\ work' = FALSE /\ age' = 0 /\ UNCHANGED <<live, sentAfterClose>>
Close == live /\ live' = FALSE /\ UNCHANGED <<age, work, sentAfterClose>>
Next == Tick \/ Send \/ Drain \/ Close \/ (~live /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Drain)
Idle == ~work /\ ~(Fault = "wait" /\ live)
IdleIndependent == ~work => Idle
NoLateSend == ~sentAfterClose
EventuallyIdle == <>Idle
====
