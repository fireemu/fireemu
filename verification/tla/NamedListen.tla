-------------------------- MODULE NamedListen --------------------------
EXTENDS Naturals
VARIABLES epoch, generation, delivered, replay, closed, version, seen
vars == <<epoch, generation, delivered, replay, closed, version, seen>>
Projects == {"owned", "sibling"}
Init ==
    /\ epoch = 0 /\ closed = {}
    /\ generation = 0 /\ delivered = 0 /\ replay = {}
    /\ version = 0 /\ seen = 0
Replace ==
    /\ epoch = 0 /\ generation < 3
    /\ generation' = generation + 1
    /\ version' \in 0..1
    /\ replay' = replay \cup {"owned"}
    /\ UNCHANGED <<epoch, delivered, closed, seen>>
Drain ==
    /\ epoch = 0
    /\ version # seen \/ "owned" \in replay
    /\ delivered' = generation /\ seen' = version /\ replay' = {}
    /\ UNCHANGED <<epoch, generation, closed, version>>
Default ==
    /\ epoch = 0 /\ epoch' = 1
    /\ closed' = Projects /\ replay' = {}
    /\ UNCHANGED <<generation, delivered, version, seen>>
Next == Replace \/ Drain \/ Default \/ (epoch = 1 /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Drain)
Isolation == closed = (IF epoch = 0 THEN {} ELSE Projects)
Pending == replay = (IF epoch = 0 /\ generation # delivered THEN {"owned"} ELSE {})
EventuallyCurrent == (generation # delivered) ~> (generation = delivered \/ epoch = 1)
=============================================================================
