----------------------- MODULE FirestorePipelineSelect -----------------------
EXTENDS Naturals, Sequences, FiniteSets
CONSTANT Fault
VARIABLES input, rows, phase, limit
vars == <<input, rows, phase, limit>>
Rows == [present : BOOLEAN, value : {1, 2}, named : BOOLEAN]
Project(row) == [present |-> row.present, value |-> row.value, named |-> FALSE]
Projected(seq) == [i \in DOMAIN seq |-> Project(seq[i])]
Init == /\ input \in UNION { [1..n -> Rows] : n \in 0..2 }
        /\ rows = input /\ phase = 0 /\ limit \in 0..2
Select == /\ phase = 0
          /\ rows' = IF Fault THEN rows ELSE Projected(rows)
          /\ phase' = 1
          /\ UNCHANGED <<input, limit>>
Limit == /\ phase = 1
         /\ rows' = SubSeq(rows, 1, IF Len(rows) < limit THEN Len(rows) ELSE limit)
         /\ phase' = 2
         /\ UNCHANGED <<input, limit>>
Done == phase = 2 /\ UNCHANGED vars
Spec == Init /\ [][Select \/ Limit \/ Done]_vars
SelectRemovesNames == phase > 0 => \A i \in DOMAIN rows : ~rows[i].named
CorrectPrefix == phase = 2 => rows = SubSeq(Projected(input), 1, Len(rows))
=============================================================================
