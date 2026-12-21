---------------------------- MODULE AppCheckToml ----------------------------
EXTENDS Naturals, Sequences

CONSTANT Fault
VARIABLES phase, budget, kind, rows, active, writes, output

vars == <<phase, budget, kind, rows, active, writes, output>>
Fields == {"appId", "enabled"}
Init ==
    /\ phase = "read"
    /\ budget = 7
    /\ kind = "absent"
    /\ rows = <<>>
    /\ active = 0
    /\ writes = {}
    /\ output = <<>>

Read == phase = "read" /\ budget > 0 /\ budget' = budget - 1

OpenRow ==
    /\ Read
    /\ kind # "other"
    /\ kind' = "array"
    /\ rows' = Append(rows, {})
    /\ active' = IF Fault = "reuse" /\ Len(rows) > 0 THEN Len(rows) ELSE Len(rows) + 1
    /\ UNCHANGED <<phase, writes, output>>

SetField ==
    /\ Read
    /\ active > 0
    /\ \E f \in Fields \ rows[active] :
         /\ rows' = [rows EXCEPT ![active] = @ \cup {f}]
         /\ writes' = writes \cup {<<Len(rows), f>>}
    /\ UNCHANGED <<phase, active, kind, output>>

LeaveRow ==
    /\ Read
    /\ active > 0
    /\ active' = 0
    /\ UNCHANGED <<phase, kind, rows, writes, output>>

SetOtherKind ==
    /\ Read
    /\ kind = "absent"
    /\ kind' = "other"
    /\ UNCHANGED <<phase, active, rows, writes, output>>

Reject ==
    /\ Read
    /\ \/ kind = "other"  \* An existing value or ordinary table conflicts with the array.
       \/ active > 0 /\ rows[active] # {}  \* Duplicate field.
       \/ kind # "other"  \* Allocation failure while opening a new row.
    /\ phase' = "failed"
    /\ UNCHANGED <<kind, rows, active, writes, output>>

Publish ==
    /\ phase = "read"
    /\ phase' = "published"
    /\ output' = rows
    /\ UNCHANGED <<budget, kind, rows, active, writes>>

Done == phase # "read" /\ UNCHANGED vars
Next == OpenRow \/ SetField \/ LeaveRow \/ SetOtherKind \/ Reject \/ Publish \/ Done
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
IndependentRows ==
    /\ active \in {0, Len(rows)}
    /\ \A i \in 1..Len(rows) : rows[i] = {f \in Fields : <<i, f>> \in writes}
PreserveKind == kind = "array" <=> Len(rows) > 0
NoPartialResult == output = IF phase = "published" THEN rows ELSE <<>>
Terminates == <>(phase # "read")
=============================================================================
