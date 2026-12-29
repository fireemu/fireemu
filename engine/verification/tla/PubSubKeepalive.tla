---- MODULE PubSubKeepalive ----
EXTENDS Naturals
CONSTANT Fault
VARIABLES live, age, work, sent, missed, sentAfterClose
vars == <<live, age, work, sent, missed, sentAfterClose>>
Init == live = TRUE /\ age = 0 /\ work = TRUE /\ sent = FALSE /\ missed = FALSE /\ sentAfterClose = FALSE
Tick == live /\ age < 2 /\ age' = age + 1 /\ UNCHANGED <<live, work, sent, missed, sentAfterClose>>
Send == /\ Fault /= "nosend"
        /\ age = 2 /\ (live \/ Fault = "late")
        /\ age' = 0 /\ sent' = TRUE /\ sentAfterClose' = ~live /\ UNCHANGED <<live, work, missed>>
Miss == /\ Fault = "nosend" /\ live /\ age = 2 /\ ~missed
        /\ missed' = TRUE /\ UNCHANGED <<live, age, work, sent, sentAfterClose>>
Drain == work /\ work' = FALSE /\ age' = 0 /\ UNCHANGED <<live, sent, missed, sentAfterClose>>
Close == live /\ live' = FALSE /\ UNCHANGED <<age, work, sent, missed, sentAfterClose>>
Next == Tick \/ Send \/ Miss \/ Drain \/ Close \/ (~live /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Drain) /\ WF_vars(Tick) /\ WF_vars(Send)
Idle == ~work /\ ~(Fault = "wait" /\ live)
IdleIndependent == ~work => Idle
NoLateSend == ~sentAfterClose
NoMissedKeepalive == ~missed
EventuallyIdle == <>Idle
EventuallySendOrClose == <>(sent \/ ~live)
====
