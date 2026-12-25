----------------------- MODULE FirestoreDeleteUpdate -----------------------
EXTENDS Sequences, Naturals
CONSTANT CheckPrefix
VARIABLES writes, deleted, status, live, published
vars == <<writes, deleted, status, live, published>>
Docs == {"a", "b"}
Init == /\ writes = <<>> /\ deleted = {} /\ status = "open"
        /\ live \in BOOLEAN /\ published = FALSE
Stage(d, op) ==
    /\ status = "open" /\ Len(writes) < 3
    /\ writes' = Append(writes, <<d, op>>)
    /\ deleted' = IF op = "delete" THEN deleted \cup {d} ELSE deleted
    /\ IF CheckPrefix /\ op = "update" /\ d \in deleted
          THEN /\ status' = "invalid" /\ live' = FALSE
          ELSE UNCHANGED <<status, live>>
    /\ UNCHANGED published
Commit == /\ status = "open" /\ status' = "done"
          /\ published' = TRUE /\ live' = FALSE /\ UNCHANGED <<writes, deleted>>
Next == (\E d \in Docs, op \in {"delete", "update"} : Stage(d, op))
        \/ Commit \/ (status # "open" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Conflict == \E i, j \in 1..Len(writes) :
    i < j /\ writes[i][2] = "delete" /\ writes[j] = <<writes[i][1], "update">>
AtomicRefusal == /\ (status = "invalid") = Conflict
                 /\ (Conflict => ~live /\ ~published)
=============================================================================
