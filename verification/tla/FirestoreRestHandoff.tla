------------------------- MODULE FirestoreRestHandoff -------------------------
EXTENDS Naturals
VARIABLES minted, owner, pending, outcome
vars == <<minted, owner, pending, outcome>>
Init == /\ minted \in BOOLEAN
        /\ owner = 1
        /\ pending = minted
        /\ outcome = "waiting"
Next == \/ /\ outcome = "waiting"
           /\ \/ /\ owner = 1 /\ owner' = 2
                 /\ UNCHANGED <<pending, outcome>>
              \/ /\ outcome' \in {"cancel", "deliver"}
                 /\ owner' = IF pending /\ outcome' = "cancel" /\ owner = 1 THEN 0 ELSE owner
                 /\ pending' = FALSE
           /\ UNCHANGED minted
        \/ /\ outcome # "waiting" /\ UNCHANGED vars
Safe == /\ (owner = 0 => minted /\ outcome = "cancel")
        /\ (minted /\ outcome = "cancel" => owner # 1)
        /\ (outcome # "waiting" => ~pending)
PreserveReuse == [] [owner = 2 => owner' = 2]_vars
Spec == Init /\ [][Next]_vars
=============================================================================
