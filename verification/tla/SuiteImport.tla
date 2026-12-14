------------------------------ MODULE SuiteImport ------------------------------
Products == {"auth", "firestore", "storage", "database"}
VARIABLES selected, present, restored, phase
vars == <<selected, present, restored, phase>>
Required == selected \cap present
Init == /\ selected \in SUBSET Products
        /\ present \in SUBSET Products
        /\ restored = {}
        /\ phase = "loading"
Next == /\ UNCHANGED <<selected, present>>
        /\ CASE phase # "loading" -> UNCHANGED <<restored, phase>>
             [] restored = Required -> phase' = "ready" /\ UNCHANGED restored
             [] OTHER -> \/ phase' = "failed" /\ restored' = {}
                         \/ /\ \E p \in Required \ restored : restored' = restored \cup {p}
                            /\ UNCHANGED phase
Safe == /\ restored \subseteq Required
        /\ (phase = "ready" => restored = Required)
        /\ (phase = "failed" => restored = {})
Spec == Init /\ [][Next]_vars
===============================================================================
