------------------------ MODULE AuthBatchSanityOwners ------------------------
EXTENDS Naturals
CONSTANTS UseLast, ForgetOthers
VARIABLES owners, primary, others

Ids == 1..3
Least(s) == IF s = {} THEN 0 ELSE CHOOSE x \in s : \A y \in s : x <= y
Nonempty(x) == IF x = 0 THEN {} ELSE {x}
Init == owners = {} /\ primary = 0 /\ others = {}

Add(u) ==
  /\ owners' = owners \cup {u}
  /\ LET first == primary = 0 \/ u < primary \/ UseLast
     IN /\ primary' = IF first THEN u ELSE primary
        /\ others' = IF first THEN (others \cup Nonempty(primary)) \ {u}
                     ELSE IF u # primary THEN others \cup {u}
                     ELSE others

Remove(u) ==
  /\ owners' = owners \ {u}
  /\ LET successor == IF ForgetOthers THEN 0 ELSE Least(others)
     IN /\ primary' = IF u = primary THEN successor ELSE primary
        /\ others' = IF u # primary THEN others \ {u}
                     ELSE IF ForgetOthers THEN {} ELSE others \ {successor}

Next == \E u \in Ids : Add(u) \/ Remove(u)
Ownership == /\ owners = (Nonempty(primary) \cup others)
             /\ primary \notin others
Smallest == primary = Least(owners)
=============================================================================
