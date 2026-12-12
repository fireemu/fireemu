---- MODULE AuthProviderDisplay ----
EXTENDS Naturals, Sequences
CONSTANT DropEmpty
VARIABLES phase, input, stored
vars == <<phase, input, stored>>
Field == {"Absent", "Empty", "Text"}
Provider == [name : Field, photo : Field]
Emit(f) == IF DropEmpty /\ f = "Empty" THEN "Absent" ELSE f
Init == /\ phase = "import" /\ input \in [1..2 -> Provider] /\ stored = <<>>
Store == /\ phase = "import" /\ phase' = "stored" /\ UNCHANGED input
         /\ stored' = [i \in 1..2 |-> [name |-> Emit(input[i].name), photo |-> Emit(input[i].photo)]]
Read == /\ phase = "stored" /\ phase' \in {"lookup", "download"} /\ UNCHANGED <<input, stored>>
Done == /\ phase \in {"lookup", "download"} /\ UNCHANGED vars
Spec == Init /\ [][Store \/ Read \/ Done]_vars
DisplayAgrees == phase \in {"lookup", "download"} => stored = input
====
