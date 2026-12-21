---- MODULE ServiceStaging ----
EXTENDS Naturals

\* The first temporary resource is a timeline on capture and an Auth tree on restore or reset.
\* The second temporary resource is always a Storage tree. Publication transfers both resources.
CONSTANT LeakSecond
VARIABLES mode, fault, step, owned, published, status
vars == <<mode, fault, step, owned, published, status>>

Init ==
  /\ mode \in {"capture", "restore", "reset"}
  /\ fault \in {"none", "first", "second", "carry", "final"}
  /\ step = "first"
  /\ owned = {}
  /\ published = FALSE
  /\ status = "pending"

Rollback(code) ==
  /\ step' = "done"
  /\ status' = code
  /\ owned' = IF LeakSecond THEN owned \ {1} ELSE {}
  /\ UNCHANGED published

Stage ==
  \/ /\ step = "first"
     /\ IF fault = "first" THEN Rollback("oom")
        ELSE /\ step' = "second"
             /\ owned' = {1}
             /\ UNCHANGED <<published, status>>
  \/ /\ step = "second"
     /\ IF fault = "second" /\ mode # "reset"
        THEN Rollback(IF mode = "restore" THEN "missing" ELSE "oom")
        ELSE /\ step' = IF mode = "capture" THEN "final" ELSE "carry"
             /\ owned' = {1, 2}
             /\ UNCHANGED <<published, status>>
  \/ /\ step = "carry"
     /\ IF fault = "carry" THEN Rollback("oom")
        ELSE /\ step' = "final"
             /\ UNCHANGED <<owned, published, status>>
  \/ /\ step = "final"
     /\ IF fault = "final" THEN Rollback("oom")
        ELSE /\ step' = "done"
             /\ status' = "ok"
             /\ published' = TRUE
             /\ owned' = {}
  \/ /\ step = "done"
     /\ UNCHANGED <<step, owned, published, status>>

Next == /\ UNCHANGED <<mode, fault>>
        /\ Stage

Expected ==
  IF fault = "none" \/ (mode = "reset" /\ fault = "second") \/ (mode = "capture" /\ fault = "carry")
  THEN "ok" ELSE IF mode = "restore" /\ fault = "second" THEN "missing" ELSE "oom"

Ownership ==
  CASE step = "first" -> owned = {}
    [] step = "second" -> owned = {1}
    [] step \in {"carry", "final"} -> owned = {1, 2}
    [] OTHER -> owned = {}

Publication ==
  /\ published = (status = "ok")
  /\ IF step = "done" THEN status = Expected ELSE status = "pending"

Spec == Init /\ [][Next]_vars
====
