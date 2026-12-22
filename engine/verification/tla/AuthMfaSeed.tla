--------------------------- MODULE AuthMfaSeed ---------------------------
EXTENDS Naturals
CONSTANT Seed, BrokenRestore
VARIABLES first, second, saved, hasSnapshot, observedRestore
vars == <<first, second, saved, hasSnapshot, observedRestore>>
Init == /\ first = Seed /\ second = Seed /\ saved = Seed
        /\ hasSnapshot = FALSE /\ observedRestore = FALSE
PatchFirst(value) == /\ first' = value /\ observedRestore' = FALSE
                     /\ UNCHANGED <<second, saved, hasSnapshot>>
PatchSecond(value) == /\ second' = value
                      /\ UNCHANGED <<first, saved, hasSnapshot, observedRestore>>
Snapshot == /\ saved' = first /\ hasSnapshot' = TRUE /\ observedRestore' = FALSE
            /\ UNCHANGED <<first, second>>
Restore == /\ hasSnapshot /\ first' = IF BrokenRestore THEN Seed ELSE saved
           /\ observedRestore' = TRUE /\ UNCHANGED <<second, saved, hasSnapshot>>
Reset == /\ first' = Seed /\ hasSnapshot' = FALSE /\ observedRestore' = FALSE
         /\ UNCHANGED <<second, saved>>
Next == (\E value \in BOOLEAN : PatchFirst(value) \/ PatchSecond(value)) \/ Snapshot \/ Restore \/ Reset
Spec == Init /\ [][Next]_vars
TypeOK == /\ first \in BOOLEAN /\ second \in BOOLEAN /\ saved \in BOOLEAN
          /\ hasSnapshot \in BOOLEAN /\ observedRestore \in BOOLEAN
RestoreKeepsSnapshot == observedRestore => first = saved
=============================================================================
