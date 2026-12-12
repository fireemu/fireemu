---- MODULE FunctionsUnserved ----
EXTENDS Naturals
CONSTANT IgnoreOverride
VARIABLES worker, configured, report, selected, published, phase
Init == /\ worker \in BOOLEAN /\ configured \in BOOLEAN /\ report \in BOOLEAN
        /\ selected = FALSE /\ published = "prior" /\ phase = "loading"
Select == /\ phase = "loading" /\ phase' = "checked"
          /\ selected' = IF IgnoreOverride THEN worker ELSE configured
          /\ UNCHANGED <<worker, configured, report, published>>
Decide == /\ phase = "checked" /\ phase' = "done"
          /\ published' = IF selected /\ ~report THEN "prior" ELSE "configured"
          /\ UNCHANGED <<worker, configured, report, selected>>
Next == Select \/ Decide \/ (phase = "done" /\ UNCHANGED <<worker, configured, report, selected, published, phase>>)
Publication == (published = "configured") = (phase = "done" /\ (~configured \/ report))
====
