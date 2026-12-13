---- MODULE SharedExportParent ----
VARIABLES parent, anchor, snapshot, expected, result
vars == <<parent, anchor, snapshot, expected, result>>
Init == /\ parent = "missing" /\ anchor = "missing"
        /\ snapshot = "none" /\ expected = "none" /\ result = "running"
Current == parent = anchor /\ snapshot = expected
Other == /\ parent = "missing" /\ parent' = "created" /\ anchor' = parent'
         /\ UNCHANGED <<snapshot, expected, result>>
Hub == /\ Current /\ parent = "created"
       /\ snapshot' = (IF snapshot = "first" THEN "second" ELSE "first")
       /\ expected' = snapshot' /\ UNCHANGED <<parent, anchor, result>>
Swap == /\ parent = "created"
        /\ \/ parent' = "external" /\ UNCHANGED snapshot
           \/ snapshot' = "external" /\ UNCHANGED parent
        /\ UNCHANGED <<anchor, expected, result>>
Exit == /\ result' = (IF Current THEN "published" ELSE "rejected")
        /\ UNCHANGED <<parent, anchor, snapshot, expected>>
Next == IF result = "running" THEN Other \/ Hub \/ Swap \/ Exit ELSE UNCHANGED vars
Safe == (parent = "external" \/ snapshot = "external") => result # "published"
Consistent == (parent # "external" /\ snapshot # "external") => (Current /\ result # "rejected")
====
