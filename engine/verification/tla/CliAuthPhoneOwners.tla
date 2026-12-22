------------------------- MODULE CliAuthPhoneOwners -------------------------
EXTENDS Naturals, FiniteSets
CONSTANTS Promote, CheckExtras
Users == 1..3
Smallest(S) == IF S = {} THEN 0 ELSE CHOOSE u \in S: \A v \in S: u <= v
VARIABLES owners, primary, extras
vars == <<owners, primary, extras>>
Init == /\ owners = {} /\ primary = 0 /\ extras = {}
Add(u) == /\ u \notin owners /\ owners' = owners \cup {u}
          /\ primary' = IF primary = 0 \/ u < primary THEN u ELSE primary
          /\ extras' = IF primary = 0 THEN extras
                       ELSE extras \cup {IF u < primary THEN primary ELSE u}
Drop(u) == /\ u \in owners /\ owners' = owners \ {u}
           /\ primary' = IF u = primary THEN (IF Promote THEN Smallest(extras) ELSE 0) ELSE primary
           /\ extras' = IF u = primary THEN extras \ {primary'} ELSE extras \ {u}
Next == (\E u \in Users: Add(u) \/ Drop(u)) \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars
OwnersAgree == /\ primary = Smallest(owners) /\ extras = owners \ {primary}
MaySet(u) == primary = 0 \/ (primary = u /\ (~CheckExtras \/ extras = {}))
AssignmentAgrees == \A u \in Users: MaySet(u) = (owners \subseteq {u})
=============================================================================
