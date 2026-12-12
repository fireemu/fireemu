------------------------- MODULE AuthBatchPriority -------------------------
EXTENDS Naturals, Sequences
CONSTANT Late
VARIABLES errors, cursor, written, reported
vars == <<errors, cursor, written, reported>>
Init == /\ errors \in SUBSET {"factor", "input", "profile"}
        /\ cursor = 1 /\ written = {} /\ reported = <<>>
First == IF "factor" \in errors THEN "factor" ELSE
         IF "input" \in errors THEN "input" ELSE
         IF "profile" \in errors THEN "profile" ELSE "none"
Read == /\ cursor <= 3
        /\ LET bad == cursor = 2 /\ errors # {}
               wrong == Late /\ "input" \in errors /\ "profile" \in errors /\ "factor" \notin errors
           IN /\ written' = IF bad THEN written ELSE written \cup {cursor}
              /\ reported' = IF bad THEN Append(reported, IF wrong THEN "profile" ELSE First) ELSE reported
        /\ cursor' = cursor + 1 /\ UNCHANGED errors
Next == Read \/ (cursor = 4 /\ UNCHANGED vars)
Priority == cursor > 2 /\ errors # {} => reported = <<First>>
Visible == written = {i \in 1..3 : i < cursor /\ (i # 2 \/ errors = {})}
============================================================================
