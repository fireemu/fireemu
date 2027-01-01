--------------------- MODULE FirestoreRunQueryStream ---------------------
EXTENDS Naturals, Sequences
CONSTANT Leak
VARIABLES phase, snapshot, releases, cursor, sent
vars == <<phase, snapshot, releases, cursor, sent>>
Rows == <<1, 2, 3, 4, 5>>

Init == /\ phase = "new" /\ snapshot = FALSE /\ releases = 0
        /\ cursor = 0 /\ sent = <<>>
Fork == /\ phase = "new" /\ phase' = "open" /\ snapshot' = TRUE
        /\ UNCHANGED <<releases, cursor, sent>>
\* A pull delivers up to two rows, or stops after one large row.
Pull == /\ phase = "open" /\ snapshot /\ cursor < Len(Rows)
        /\ \E last \in (cursor + 1)..(cursor + 2) :
             /\ last <= Len(Rows)
             /\ sent' = sent \o SubSeq(Rows, cursor + 1, last)
             /\ cursor' = last
        /\ UNCHANGED <<phase, snapshot, releases>>
Release == /\ snapshot' = FALSE /\ releases' = releases + 1
Finish == /\ phase = "open" /\ cursor = Len(Rows) /\ phase' = "done"
          /\ Release /\ UNCHANGED <<cursor, sent>>
Cancel == /\ phase = "open" /\ phase' = "cancelled"
          /\ IF Leak THEN UNCHANGED <<snapshot, releases>> ELSE Release
          /\ UNCHANGED <<cursor, sent>>
Next == Fork \/ Pull \/ Finish \/ Cancel \/ (phase \in {"done", "cancelled"} /\ UNCHANGED vars)
Ownership == /\ snapshot = (phase = "open")
             /\ releases = IF phase \in {"done", "cancelled"} THEN 1 ELSE 0
Delivery == /\ sent = SubSeq(Rows, 1, cursor)
            /\ phase = "done" => sent = Rows
=============================================================================
