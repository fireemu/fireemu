------------------------- MODULE AuthBatchPriority -------------------------
EXTENDS Naturals, Sequences
CONSTANTS Late, SkipRequest
VARIABLES valid, errors, cursor, written, reported
vars == <<valid, errors, cursor, written, reported>>
Init == /\ valid \in BOOLEAN
        /\ errors \in SUBSET {"factor", "input", "profile"}
        /\ cursor = 1 /\ written = {} /\ reported = <<>>
First == IF "factor" \in errors THEN "factor" ELSE
         IF "input" \in errors THEN "input" ELSE
         IF "profile" \in errors THEN "profile" ELSE "none"
Choose == IF "profile" \in errors /\ (Late \/ errors = {"profile"}) /\ "factor" \notin errors
          THEN "profile" ELSE IF "factor" \in errors THEN "factor" ELSE "input"
Read == /\ valid \/ SkipRequest
        /\ cursor <= 3
        /\ LET bad == cursor = 2 /\ errors # {}
           IN /\ written' = IF bad THEN written ELSE written \cup {cursor}
              /\ reported' = IF bad THEN Append(reported, Choose) ELSE reported
        /\ cursor' = cursor + 1 /\ UNCHANGED <<valid, errors>>
Reject == /\ ~valid /\ ~SkipRequest /\ cursor = 1
          /\ cursor' = 4 /\ UNCHANGED <<valid, errors, written, reported>>
Next == Reject \/ Read \/ (cursor = 4 /\ UNCHANGED vars)
Rejected == ~valid => (written = {} /\ reported = <<>>)
Priority == valid /\ cursor > 2 /\ errors # {} => reported = <<First>>
Visible == valid => written = {i \in 1..3 : i < cursor /\ (i # 2 \/ errors = {})}
============================================================================
