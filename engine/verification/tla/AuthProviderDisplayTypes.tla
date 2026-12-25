---- MODULE AuthProviderDisplayTypes ----
EXTENDS Naturals, Sequences
CONSTANT AcceptInvalid
VARIABLES at, types, stored, rejected
vars == <<at, types, stored, rejected>>
Valid(pair) == pair[1] /\ pair[2]
Init == /\ at = 1 /\ types \in [1..3 -> [1..2 -> BOOLEAN]] /\ stored = {} /\ rejected = {}
Import == /\ at <= 3 /\ at' = at + 1 /\ UNCHANGED types
          /\ stored' = IF Valid(types[at]) \/ AcceptInvalid THEN stored \cup {at} ELSE stored
          /\ rejected' = IF Valid(types[at]) THEN rejected ELSE rejected \cup {at}
Done == /\ at = 4 /\ UNCHANGED vars
Spec == Init /\ [][Import \/ Done]_vars
RowsAgree == /\ stored = {i \in 1..(at-1) : Valid(types[i])}
             /\ rejected = {i \in 1..(at-1) : ~Valid(types[i])}
====
