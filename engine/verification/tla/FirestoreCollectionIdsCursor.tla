---- MODULE FirestoreCollectionIdsCursor ----
EXTENDS Naturals

CONSTANT IgnoreDatabase
VARIABLES generation, cursor, attempted, accepted

Projects == {"first", "second"}
Databases == {"default", "named"}
Parents == {"root", "missing"}
Scopes == [project: Projects, database: Databases, parent: Parents, epoch: 0..1]
vars == <<generation, cursor, attempted, accepted>>

Init ==
    /\ generation = 0
    /\ cursor \in Scopes
    /\ cursor.epoch = generation
    /\ attempted = cursor
    /\ accepted = TRUE

Issue ==
    /\ cursor' \in Scopes
    /\ cursor'.epoch = generation
    /\ attempted' = cursor'
    /\ accepted' = TRUE
    /\ UNCHANGED generation

Continue ==
    /\ attempted' \in Scopes
    /\ attempted'.epoch = generation
    /\ accepted' = (cursor.project = attempted'.project
                     /\ (IgnoreDatabase \/ cursor.database = attempted'.database)
                     /\ cursor.epoch = attempted'.epoch)
    /\ UNCHANGED <<generation, cursor>>

Reset ==
    /\ generation = 0
    /\ generation' = 1
    /\ UNCHANGED <<cursor, attempted, accepted>>

Spec == Init /\ [][Issue \/ Continue \/ Reset]_vars

ExactScope ==
    accepted = (cursor.project = attempted.project
                /\ cursor.database = attempted.database
                /\ cursor.epoch = attempted.epoch)
====
