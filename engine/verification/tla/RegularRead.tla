--------------------------- MODULE RegularRead ---------------------------
EXTENDS Naturals, Sequences
VARIABLES phase, bytes
vars == <<phase, bytes>>
Source == <<1, 2, 3>>
Init == phase = "open" /\ bytes = <<>>
Open == /\ phase = "open"
        /\ phase' \in {"open", "check", "failed"}
        /\ UNCHANGED bytes
Check == /\ phase = "check"
         /\ phase' \in {"blocking", "failed"}
         /\ UNCHANGED bytes
\* EINTR can follow a partial transfer. Retry from the first unread byte.
Read == /\ phase = "blocking"
        /\ \E n \in Len(bytes)..Len(Source):
             /\ bytes' = bytes \o SubSeq(Source, Len(bytes) + 1, n)
             /\ phase' \in {"failed", IF n = Len(Source) THEN "done" ELSE "blocking"}
Next == Open \/ Check \/ Read \/ (phase \in {"done", "failed"} /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Prefix == bytes = SubSeq(Source, 1, Len(bytes))
Complete == phase = "done" => bytes = Source
Checked == [][bytes' # bytes => phase = "blocking"]_vars
==========================================================================
