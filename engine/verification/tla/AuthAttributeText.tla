--------------------------- MODULE AuthAttributeText ---------------------------
EXTENDS Naturals
CONSTANT Fault
VARIABLES source, wanted, phase, result, expected
vars == <<source,wanted,phase,result,expected>>
Values == {"padded","escaped","empty","sorted","missing"}
Init == /\ source = "absent" /\ wanted = "absent" /\ phase = 0
        /\ result = "ok" /\ expected = "ok"
Priority(syntax, conflict, large) ==
    CASE syntax -> "syntax" [] ~syntax /\ conflict -> "conflict"
      [] ~syntax /\ ~conflict /\ large -> "size" [] OTHER -> "ok"
Edit == /\ phase < 2
        /\ phase' = phase + 1
        /\ \E v \in Values, syntax, conflict, large \in BOOLEAN :
             LET reply == IF syntax THEN "syntax"
                          ELSE IF Fault = "priority" /\ large THEN "size"
                          ELSE IF conflict THEN "conflict" ELSE IF large THEN "size" ELSE "ok"
             IN /\ result' = reply
                /\ expected' = Priority(syntax, conflict, large)
                /\ wanted' = IF expected' = "ok" /\ v # "missing" THEN v ELSE wanted
                /\ source' = IF reply # "ok" \/ v = "missing" THEN source
                             ELSE IF Fault = "drop" THEN "sorted"
                             ELSE IF phase # 0 /\ Fault = "stale" THEN source ELSE v
Next == Edit \/ (phase = 2 /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Edit)
Original == source = wanted
ErrorOrder == result = expected
Done == <> (phase = 2)
=================================================================================
