---- MODULE FunctionsDiscoveryDeadline ----
EXTENDS Naturals
CONSTANTS Fault, Stages
VARIABLES now, deadline, last, extend
vars == <<now, deadline, last, extend>>
Window == 2
Limit == Stages * Window
Init == now = 0 /\ deadline = Window /\ last = 0 /\ extend \in BOOLEAN
Next == /\ now < deadline /\ UNCHANGED extend
        /\ now' = now + 1
        /\ \/ UNCHANGED <<deadline, last>>
           \/ /\ last' = now'
              /\ deadline' = IF ~extend \/ Fault = "fixed" THEN deadline
                             ELSE IF now' + Window > Limit /\ Fault # "uncapped"
                                  THEN Limit ELSE now' + Window
Spec == Init /\ [][Next]_vars
StageBudget == IF ~extend THEN deadline = Window ELSE deadline >= last + Window \/ deadline = Limit
Bounded == deadline <= Limit
====
