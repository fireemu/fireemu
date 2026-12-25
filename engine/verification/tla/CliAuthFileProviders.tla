---------------------- MODULE CliAuthFileProviders ----------------------
EXTENDS Naturals, Sequences
CONSTANT Fault
VARIABLES rows, used, saved, phase, cursor
vars == <<rows, used, saved, phase, cursor>>
Prior == <<"prior">>
Init == /\ rows \in [1..3 -> {"a", "b", "derived", "invalid"}]
        /\ phase = "reading" /\ cursor = 1
        /\ used = <<>> /\ saved = Prior
IsLinked(x) == x \in {"a","b"}
Expected == SelectSeq(rows, IsLinked)
Valid == "invalid" \notin {rows[i] : i \in DOMAIN rows} /\ Len(Expected) <= 2
Read == /\ phase = "reading" /\ cursor <= Len(rows)
        /\ LET x == rows[cursor] IN
             IF x = "invalid" \/ (IsLinked(x) /\ Len(used) = 2)
             THEN /\ phase' = "refused"
                  /\ saved' = IF Fault = "partial" THEN used ELSE Prior
                  /\ UNCHANGED used
             ELSE /\ used' = IF ~IsLinked(x) THEN used ELSE IF Fault = "reorder" THEN <<x>> \o used ELSE Append(used,x)
                  /\ UNCHANGED <<phase,saved>>
        /\ cursor' = cursor + 1
        /\ UNCHANGED rows
Publish == /\ phase = "reading" /\ cursor > Len(rows)
           /\ saved' = used /\ phase' = "published"
           /\ UNCHANGED <<rows, cursor, used>>
Next == Read \/ Publish \/ (phase # "reading" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Read \/ Publish)
Preserved == phase # "published" => saved = Prior
Ordered == phase = "published" => Valid /\ saved = Expected
Bounded == Len(used) <= 2 /\ (phase = "refused" => ~Valid)
Complete == <> (phase # "reading")
=============================================================================
