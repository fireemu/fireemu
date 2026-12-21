----------------------- MODULE FunctionsTaskRoute -----------------------
EXTENDS Naturals
CONSTANTS Decode, SkipParse
VARIABLES name, body, queued, scheduled, result
vars == <<name, body, queued, scheduled, result>>
Init ==
  /\ name \in {"absent", "unknown", "ordinary", "schedule", "queue", "encoded"}
  /\ body \in {"bad", "all", "one", "missing", "invalid"}
  /\ queued = 2 /\ scheduled = 0 /\ result = "open"

Target == IF Decode /\ name = "encoded" THEN "queue" ELSE name
Dispatch ==
  /\ result = "open"
  /\ UNCHANGED <<name, body>>
  /\ result' = CASE body = "bad" /\ ~SkipParse -> "json"
                  [] Target = "queue" -> IF body = "invalid" THEN "task" ELSE "released"
                  [] Target = "schedule" -> "enqueued"
                  [] Target = "absent" -> "notfound"
                  [] OTHER -> "argument"
  /\ scheduled' = IF result' = "enqueued" THEN scheduled + 1 ELSE scheduled
  /\ queued' = IF result' = "released" THEN
                    CASE body = "all" -> 0 [] body = "one" -> 1 [] OTHER -> queued
                 ELSE queued

Next == Dispatch \/ (result # "open" /\ UNCHANGED vars)
Precedence == body = "bad" /\ result # "open" => result = "json"
Selection == /\ (result = "released" => name = "queue")
             /\ (result = "enqueued" => name = "schedule")
             /\ (result \notin {"enqueued", "released"} => queued = 2 /\ scheduled = 0)
Effect == /\ (result = "enqueued" => scheduled = 1 /\ queued = 2)
          /\ (result = "released" =>
                 scheduled = 0 /\ queued = (IF body = "all" THEN 0 ELSE IF body = "one" THEN 1 ELSE 2))
=========================================================================
