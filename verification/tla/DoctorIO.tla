---------------------------- MODULE DoctorIO ----------------------------
EXTENDS Naturals
VARIABLES phase, remaining, used, held, local
vars == <<phase, remaining, used, held, local>>
Limit == 2
Init ==
    /\ phase \in {"resolve", "probe"}
    /\ remaining = 7
    /\ used = 0
    /\ held = IF phase = "probe" THEN {"pipe", "child"} ELSE {}
    /\ local \in BOOLEAN

Finish ==
    /\ phase' = "done"
    /\ held' = {}
    /\ UNCHANGED <<remaining, used, local>>

Step ==
    /\ remaining > 0
    /\ remaining' = remaining - 1
    /\ UNCHANGED local
    /\ \/ /\ phase = "resolve" /\ local
          /\ phase' = "connect" /\ held' = {"socket"} /\ UNCHANGED used
       \/ /\ phase \in {"connect", "send", "recv", "probe"}
          /\ UNCHANGED held
          /\ \/ UNCHANGED <<phase, used>>
             \/ /\ phase = "connect" /\ phase' = "send" /\ UNCHANGED used
             \/ /\ phase = "send" /\ phase' = "recv" /\ UNCHANGED used
             \/ /\ phase = "recv" /\ used < Limit
                /\ used' = used + 1 /\ UNCHANGED phase

Next == IF phase = "done" THEN UNCHANGED vars ELSE Finish \/ Step
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Safe == /\ used <= Limit
        /\ ("socket" \in held => local)
        /\ (phase = "done" => held = {})
Terminates == <>(phase = "done")
=========================================================================
