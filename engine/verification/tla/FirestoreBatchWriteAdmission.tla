------------------ MODULE FirestoreBatchWriteAdmission ------------------
EXTENDS Naturals
CONSTANT Partial
VARIABLES rows, stage, pos, applied
vars == <<rows, stage, pos, applied>>
Indices == 1..3
Init == /\ rows \in [Indices -> {"valid", "precondition", "badValue", "badOperation"}]
        /\ stage = "json"
        /\ pos = 1
        /\ applied = {}
Check(which, problem, next) ==
    /\ stage = which
    /\ IF rows[pos] = problem
       THEN /\ stage' = problem /\ UNCHANGED pos
       ELSE /\ stage' = IF pos = 3 THEN next ELSE which
            /\ pos' = IF pos = 3 THEN 1 ELSE pos + 1
    /\ applied' = IF Partial /\ rows[pos] = "valid" THEN applied \cup {pos} ELSE applied
    /\ UNCHANGED rows
Apply == /\ stage = "apply"
         /\ applied' = IF rows[pos] = "valid" THEN applied \cup {pos} ELSE applied
         /\ stage' = IF pos = 3 THEN "done" ELSE "apply"
         /\ pos' = pos + 1
         /\ UNCHANGED rows
Next == Check("json", "badValue", "decode") \/ Check("decode", "badOperation", "apply") \/ Apply
        \/ (stage \in {"badValue", "badOperation", "done"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
NoEarlyWrite == applied # {} => stage \in {"apply", "done"}
ConversionFirst == stage = "badOperation" => \A i \in Indices : rows[i] # "badValue"
IndependentResults == stage = "done" => applied = {i \in Indices : rows[i] = "valid"}
NoMalformedSuccess == stage \in {"apply", "done"} => \A i \in Indices : rows[i] \in {"valid", "precondition"}
=========================================================================
