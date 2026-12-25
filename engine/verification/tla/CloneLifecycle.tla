---- MODULE CloneLifecycle ----
CONSTANTS Locked, Recheck
VARIABLES reader, writer, parent, child
vars == <<reader, writer, parent, child>>

Init == /\ reader = "idle" /\ writer = "idle"
        /\ parent = "live" /\ child = "open"

Read == /\ reader = "idle" /\ (~Locked \/ writer # "writing")
        /\ reader' = "reading" /\ UNCHANGED <<writer, parent, child>>
Write == /\ writer = "idle" /\ (~Locked \/ reader # "reading")
         /\ writer' = "writing" /\ UNCHANGED <<reader, parent, child>>
FinishRead == /\ reader = "reading" /\ reader' = "done"
              /\ UNCHANGED <<writer, parent, child>>
FinishWrite == /\ writer = "writing" /\ writer' = "done"
               /\ UNCHANGED <<reader, parent, child>>
Exit == /\ parent = "live" /\ parent' = "gone"
        /\ UNCHANGED <<reader, writer, child>>
Dispose == /\ child = "open"
           /\ child' = IF parent = "gone" THEN "closed" ELSE "deleting"
           /\ UNCHANGED <<reader, writer, parent>>
Delete == /\ child = "deleting"
          /\ child' \in {"closed", IF parent = "live" THEN "open"
                                   ELSE IF Recheck THEN "closed" ELSE "failed"}
          /\ UNCHANGED <<reader, writer, parent>>
Next == Read \/ Write \/ FinishRead \/ FinishWrite \/ Exit \/ Dispose \/ Delete
        \/ (reader = "done" /\ writer = "done" /\ child = "closed" /\ UNCHANGED vars)
Exclusive == ~(reader = "reading" /\ writer = "writing")
Released == child # "failed"
====
