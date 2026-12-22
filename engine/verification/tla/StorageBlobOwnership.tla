-------------------------- MODULE StorageBlobOwnership --------------------------
EXTENDS Naturals, FiniteSets

CONSTANT PrematureDelete
VARIABLES live, snapshot, stage, files, reservations
vars == <<live, snapshot, stage, files, reservations>>
Ids == {1, 2}
Readers == {1, 2}
Blob(n) == IF n = 0 THEN {} ELSE {n}
Owned(l, s, t) == Blob(l) \cup Blob(s) \cup Blob(t)

Init == /\ live = 0
        /\ snapshot = 0
        /\ stage = 0
        /\ files = {}
        /\ reservations = {}

Reserve(reader) ==
    /\ reader \notin reservations
    /\ Cardinality(reservations) < 1
    /\ reservations' = reservations \cup {reader}
    /\ UNCHANGED <<live, snapshot, stage, files>>

Release(reader) ==
    /\ reader \in reservations
    /\ reservations' = reservations \ {reader}
    /\ UNCHANGED <<live, snapshot, stage, files>>

Prepare(id) ==
    /\ stage = 0
    /\ id \notin files
    /\ reservations # {}
    /\ stage' = id
    /\ files' = files \cup {id}
    /\ UNCHANGED <<live, snapshot, reservations>>

Publish ==
    /\ stage # 0
    /\ live' = stage
    /\ stage' = 0
    /\ files' = Owned(live', snapshot, 0)
    /\ UNCHANGED <<snapshot, reservations>>

Abort ==
    /\ stage # 0
    /\ stage' = 0
    /\ files' = Owned(live, snapshot, 0)
    /\ UNCHANGED <<live, snapshot, reservations>>

Capture ==
    /\ snapshot' = live
    /\ files' = Owned(live, snapshot', stage)
    /\ UNCHANGED <<live, stage, reservations>>

Restore ==
    /\ snapshot # 0
    /\ live' = snapshot
    /\ files' = Owned(live', snapshot, stage)
    /\ UNCHANGED <<snapshot, stage, reservations>>

Delete ==
    /\ live # 0
    /\ live' = 0
    /\ files' = IF PrematureDelete THEN files \ {live} ELSE Owned(0, snapshot, stage)
    /\ UNCHANGED <<snapshot, stage, reservations>>

DropSnapshot ==
    /\ snapshot # 0
    /\ snapshot' = 0
    /\ files' = Owned(live, 0, stage)
    /\ UNCHANGED <<live, stage, reservations>>

Next == Capture \/ Restore \/ Delete \/ DropSnapshot \/ Publish \/ Abort \/
        (\E id \in Ids : Prepare(id)) \/ (\E reader \in Readers : Reserve(reader) \/ Release(reader))
Spec == Init /\ [][Next]_vars
NoDanglingBlob == Owned(live, snapshot, stage) \subseteq files
NoUnownedFile == files \subseteq Owned(live, snapshot, stage)
BudgetBound == Cardinality(reservations) <= 1
=============================================================================
