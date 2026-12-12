---------------------------- MODULE ListenUnary -----------------------------
CONSTANT Fault
VARIABLES value, target, visible, previous, event
vars == <<value, target, visible, previous, event>>

Operators == {"IS_NULL", "IS_NAN", "IS_NOT_NULL", "IS_NOT_NAN"}
Values == {"deleted", "missing", "null", "nan", "other"}
Expected(t) ==
    CASE t = "IS_NULL" -> {"null"}
      [] t = "IS_NAN" -> {"nan"}
      [] t = "IS_NOT_NULL" -> {"nan", "other"}
      [] t = "IS_NOT_NAN" -> {"other"}
      [] OTHER -> {}

Included(t, v) ==
    /\ t \in Operators
    /\ v # "deleted"
    /\ (v # "missing" \/ Fault = "missing")
    /\ CASE t = "IS_NULL" -> v = "null"
         [] t = "IS_NAN" -> v = "nan"
         [] t = "IS_NOT_NULL" -> v # "null"
         [] OTHER -> v # "null" /\ v # "nan"

Init ==
    /\ value \in Values
    /\ target = "closed"
    /\ visible = FALSE /\ previous = FALSE /\ event = "none"

\* Each write also changes an unfiltered revision field, even if the value class stays the same.
Snapshot(t, v) ==
    /\ value' = v /\ target' = t
    /\ visible' = Included(t, v)
    /\ previous' = visible
    /\ event' = IF visible' THEN "change"
                ELSE IF visible THEN (IF v = "deleted" THEN "delete" ELSE "exit")
                ELSE "none"

Add == /\ target = "closed"
       /\ \E op \in Operators : Snapshot(op, value)
Write == \E v \in Values : Snapshot(target, v)
Remove ==
    /\ target \in Operators
    /\ target' = "closed" /\ UNCHANGED value
    /\ visible' = FALSE /\ previous' = FALSE /\ event' = "none"

Next == Add \/ Write \/ Remove
Spec == Init /\ [][Next]_vars
Matching == visible = (value \in Expected(target))
Delivery == /\ (event = "change") = visible
            /\ (event = "exit") = (previous /\ ~visible /\ value # "deleted")
            /\ (event = "delete") = (previous /\ value = "deleted")
            /\ (event = "none") = (~previous /\ ~visible)
=============================================================================
