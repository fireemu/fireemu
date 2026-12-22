---- MODULE FirestoreNoop ----
EXTENDS Naturals, Sequences
VARIABLES clock, updated, commits
Init == clock = 0 /\ updated = 0 /\ commits = <<>>
Write(kind) ==
    /\ clock < 5
    /\ clock' = clock + 1
    /\ updated' = IF kind = "change" THEN clock' ELSE updated
    /\ commits' = Append(commits, kind)
Next == (\E kind \in {"change", "same", "missingDelete", "sameTransaction"} : Write(kind))
        \/ (clock = 5 /\ UNCHANGED <<clock, updated, commits>>)
ClockOrder == clock = Len(commits) /\ updated <= clock
Preserved == /\ (updated = 0 \/ commits[updated] = "change")
             /\ \A i \in (updated+1)..clock : commits[i] # "change"
====
