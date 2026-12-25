---- MODULE FunctionsRetryDefaults ----
EXTENDS Naturals
CONSTANT ReplaceZero
VARIABLES production, declared, limit, attempts
Absent == 101
Loading == 102
Init == /\ production \in BOOLEAN
        /\ declared \in {Absent, 0, 4}
        /\ limit = Loading
        /\ attempts = 0
Load == /\ limit = Loading
        /\ limit' = IF declared = Absent \/ (ReplaceZero /\ declared = 0)
                    THEN IF production THEN 100 ELSE 3
                    ELSE declared
        /\ UNCHANGED <<production, declared, attempts>>
Dispatch == /\ limit # Loading
            /\ attempts' = IF attempts = 0 \/ attempts < limit THEN attempts + 1 ELSE attempts
            /\ UNCHANGED <<production, declared, limit>>
Next == Load \/ Dispatch
Policy == IF limit = Loading THEN attempts = 0
          ELSE /\ (declared # Absent => limit = declared)
               /\ (declared = Absent => limit = IF production THEN 100 ELSE 3)
               /\ attempts <= (IF limit = 0 THEN 1 ELSE limit)
====
