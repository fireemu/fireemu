------------------------ MODULE AuthBatchPrimaryPhones ------------------------
EXTENDS Naturals
CONSTANT RejectShared
VARIABLES step, records, refused, who, number, overwrite, strict
vars == <<step, records, refused, who, number, overwrite, strict>>
NoPhone == 0
Shared == 1
Previous == 2
Invalid == 4
Initial == [u \in 1..4 |-> CASE u = 3 -> Shared [] u = 2 -> Previous [] OTHER -> NoPhone]
Allowed(u, n, r) == n # Invalid /\ (r[u] = NoPhone \/ overwrite \/ strict)
Init == /\ step = 0 /\ records = Initial /\ refused = {}
        /\ who \in 1..2 /\ number \in 1..4 /\ overwrite \in BOOLEAN /\ strict \in BOOLEAN
Import == /\ step < 2
          /\ LET u == IF step = 0 THEN who ELSE 4
                 n == IF step = 0 THEN number ELSE Shared
                 shared == \E other \in 1..4: other # u /\ records[other] = n
                 accept == Allowed(u, n, records) /\ ~(RejectShared /\ shared)
             IN /\ records' = IF accept THEN [records EXCEPT ![u] = n] ELSE records
                /\ refused' = IF accept THEN refused ELSE refused \cup {step}
          /\ step' = step + 1 /\ UNCHANGED <<who, number, overwrite, strict>>
Next == Import \/ (step = 2 /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
FirstAccepted == number # Invalid /\ (who = 1 \/ strict \/ overwrite)
AfterFirst == IF FirstAccepted THEN [Initial EXCEPT ![who] = number] ELSE Initial
Expected == CASE step = 0 -> Initial [] step = 1 -> AfterFirst [] OTHER -> [AfterFirst EXCEPT ![4] = Shared]
RowsAgree == /\ records = Expected /\ refused = IF step > 0 /\ ~FirstAccepted THEN {0} ELSE {}
==============================================================================
