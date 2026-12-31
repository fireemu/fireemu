------------------------- MODULE StorageIacHolds -------------------------
CONSTANT IgnoreHold
VARIABLES temporary, event, violation
Init == /\ temporary = FALSE
        /\ event \in BOOLEAN
        /\ violation = FALSE
Patch == /\ temporary' \in BOOLEAN
         /\ event' \in BOOLEAN
         /\ UNCHANGED violation
Replace == /\ event' \in BOOLEAN
           /\ temporary' = FALSE
           /\ violation' = (temporary \/ event)
Next == Patch \/ ((IgnoreHold \/ ~(temporary \/ event)) /\ Replace)
Protected == ~violation
=========================================================================
