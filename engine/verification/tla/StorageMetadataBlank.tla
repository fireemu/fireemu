-------------------------- MODULE StorageMetadataBlank --------------------------
EXTENDS Naturals

CONSTANT Mode
VARIABLES phase, route, body, original, actual, response, readback
vars == <<phase, route, body, original, actual, response, readback>>

Missing == [generation |-> 0, cache |-> "none"]
Stored == [generation |-> 2, cache |-> "no-cache"]
ParseError == IF route = "firebase" THEN "parser" ELSE "eof"
AbsentError == IF route = "firebase" THEN "forbidden" ELSE "missing"
Updated == [generation |-> original.generation + 1,
            cache |-> CASE body = "object" -> "public"
                       [] route = "put" -> "none"
                       [] OTHER -> original.cache]

Init ==
  /\ phase = "parse"
  /\ route \in {"put", "patch", "firebase"}
  /\ body \in {"empty", "blank", "object"}
  /\ original \in {Missing, Stored}
  /\ actual = original
  /\ response = "pending"
  /\ readback = Missing

Parse ==
  /\ phase = "parse"
  /\ IF body = "blank" /\ Mode # "accept"
     THEN /\ phase' = "read"
          /\ response' = ParseError
          /\ actual' = IF Mode = "publish" THEN Updated ELSE actual
     ELSE /\ phase' = "lookup"
          /\ UNCHANGED <<response, actual>>
  /\ UNCHANGED <<route, body, original, readback>>

Lookup ==
  /\ phase = "lookup"
  /\ phase' = "read"
  /\ IF actual = Missing
     THEN /\ response' = AbsentError
          /\ UNCHANGED actual
     ELSE /\ response' = "ok"
          /\ actual' = Updated
  /\ UNCHANGED <<route, body, original, readback>>

Read ==
  /\ phase = "read"
  /\ phase' = "done"
  /\ readback' = actual
  /\ UNCHANGED <<route, body, original, actual, response>>

Next == Parse \/ Lookup \/ Read \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars

Expected == CASE body = "blank" -> ParseError
              [] original = Missing -> AbsentError
              [] OTHER -> "ok"
ParseFirst == phase \in {"read", "done"} => response = Expected
NoPublication == Expected # "ok" => actual = original
ReadMatches == phase = "done" => readback = IF Expected = "ok" THEN Updated ELSE original
=============================================================================
