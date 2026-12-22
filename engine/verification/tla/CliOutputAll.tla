--------------------------- MODULE CliOutputAll ---------------------------
VARIABLES grouped, phase, cause, quiet, announced, exported, publish
vars == <<grouped, phase, cause, quiet, announced, exported, publish>>
Signals == {"interrupt", "terminate", "hangup", "quit"}
Init == /\ grouped = FALSE
        /\ phase = "starting" /\ cause = "none"
        /\ quiet \in BOOLEAN /\ publish \in BOOLEAN
        /\ announced = FALSE /\ exported = FALSE
ChildFirst == /\ phase = "starting" /\ ~grouped /\ grouped' = TRUE
              /\ UNCHANGED <<phase, cause, announced, exported>>
Parent == /\ phase = "starting"
          /\ \E result \in {"success", "EPERM", "failure"} :
               /\ grouped' = (grouped \/ result = "success")
               /\ phase' = IF result = "success" \/ (result = "EPERM" /\ grouped)
                           THEN "ready" ELSE "cleanup"
          /\ UNCHANGED <<cause, announced, exported>>
Stop == /\ phase = "ready" /\ phase' = "cleanup"
        /\ cause' \in Signals \cup {"eof", "child"}
        /\ announced' = (~quiet /\ cause' \in Signals)
        /\ UNCHANGED <<grouped, exported>>
Cleanup == /\ phase = "cleanup"
           /\ phase' \in {"reaped", "kill"}
           /\ exported' = (publish /\ phase' = "reaped" /\ cause # "none" /\ ~quiet)
           /\ UNCHANGED <<grouped, cause, announced>>
Kill == /\ phase = "kill" /\ phase' = "reaped"
        /\ UNCHANGED <<grouped, cause, announced, exported>>
Next == /\ ChildFirst \/ Parent \/ Stop \/ Cleanup \/ Kill \/ (phase = "reaped" /\ UNCHANGED vars)
        /\ UNCHANGED <<quiet, publish>>
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Output == /\ (phase = "ready" => grouped)
          /\ (announced => ~quiet /\ cause \in Signals)
          /\ (exported => ~quiet /\ publish /\ phase = "reaped")
Reaped == <>(phase = "reaped")
=============================================================================
