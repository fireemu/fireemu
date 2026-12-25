---- MODULE WatchRetry ----
EXTENDS Naturals
CONSTANT Cancel
VARIABLES stopped, pending, delay
Init == /\ stopped = FALSE /\ pending = FALSE /\ delay = 250
Close == /\ ~stopped /\ ~pending /\ pending' = TRUE /\ UNCHANGED stopped
         /\ delay' \in {250, IF delay < 5000 THEN delay * 2 ELSE 10000}
Retry == /\ pending /\ pending' = FALSE /\ UNCHANGED <<stopped, delay>>
Stop == /\ stopped' = TRUE /\ pending' = IF Cancel THEN FALSE ELSE pending
        /\ UNCHANGED delay
Next == Close \/ Retry \/ Stop
Safe == /\ delay \in 250..10000 /\ (stopped => ~pending)
====
