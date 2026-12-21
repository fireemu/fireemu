----------------------------- MODULE FunctionWorkers -----------------------------
EXTENDS Naturals
CONSTANT DuplicateStart
VARIABLES phase, live, waiting, stopped
vars == <<phase, live, waiting, stopped>>
Names == {"alpha", "beta"}
Init == /\ phase = [i \in Names |-> "idle"]
        /\ live = [i \in Names |-> 0]
        /\ waiting = [i \in Names |-> 0]
        /\ stopped = FALSE

Request(i) ==
    /\ ~stopped
    /\ waiting[i] < 2
    /\ waiting' = [waiting EXCEPT ![i] = @ + 1]
    /\ phase' = [phase EXCEPT ![i] = IF @ = "idle" THEN "starting" ELSE @]
    /\ live' = [live EXCEPT ![i] = IF phase[i] = "idle" \/ (DuplicateStart /\ phase[i] = "starting")
                                      THEN @ + 1 ELSE @]
    /\ UNCHANGED stopped

Ready(i) ==
    /\ phase[i] = "starting"
    /\ phase' = [phase EXCEPT ![i] = "ready"]
    /\ UNCHANGED <<live, waiting, stopped>>

Complete(i) ==
    /\ phase[i] = "ready" /\ waiting[i] > 0
    /\ waiting' = [waiting EXCEPT ![i] = @ - 1]
    /\ UNCHANGED <<phase, live, stopped>>

Exit(i) ==
    /\ phase[i] # "idle"
    /\ phase' = [phase EXCEPT ![i] = "idle"]
    /\ waiting' = [waiting EXCEPT ![i] = 0]
    /\ live' = [live EXCEPT ![i] = 0]
    /\ UNCHANGED stopped

Stop == /\ ~stopped /\ stopped' = TRUE
        /\ phase' = [i \in Names |-> "idle"]
        /\ live' = [i \in Names |-> 0]
        /\ waiting' = [i \in Names |-> 0]

Next == Stop \/ (stopped /\ UNCHANGED vars) \/
        (\E i \in Names : Request(i) \/ Ready(i) \/ Complete(i) \/ Exit(i))
SingleOwner == \A i \in Names :
    /\ live[i] = (IF phase[i] = "idle" THEN 0 ELSE 1)
    /\ (waiting[i] > 0 => live[i] = 1)
    /\ (stopped => phase[i] = "idle")
=============================================================================
