--------------------------- MODULE AuthAttributeText ---------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES source, wanted, phase
vars == <<source,wanted,phase>>
Values == {"padded","escaped","empty","sorted"}
Init == /\ source = "absent" /\ wanted = "absent" /\ phase = 0
Write(v) == /\ v \in Values
            /\ wanted' = v
            /\ source' = IF Fault = "drop" THEN "sorted"
                         ELSE IF phase # 0 /\ Fault = "stale" THEN source ELSE v
Edit == /\ phase < 2
        /\ phase' = phase + 1
        /\ \/ \E v \in Values : Write(v)
           \/ \E op \in {"rejected","missing","other"} : UNCHANGED <<source,wanted>>
Next == Edit \/ (phase = 2 /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Edit)
Original == source = wanted
Done == <> (phase = 2)
=================================================================================
