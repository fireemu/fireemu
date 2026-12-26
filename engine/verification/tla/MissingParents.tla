---- MODULE MissingParents ----
CONSTANT TrackParents
VARIABLES read, committed, aborted
Init == /\ read = {} /\ committed = {} /\ aborted = {}
Observe(t) == /\ committed = {} /\ read' = read \cup {t} /\ UNCHANGED <<committed, aborted>>
Commit(t) == /\ t \in read \ (committed \cup aborted)
             /\ IF TrackParents /\ committed # {}
                THEN /\ aborted' = aborted \cup {t} /\ UNCHANGED committed
                ELSE /\ committed' = committed \cup {t} /\ UNCHANGED aborted
             /\ UNCHANGED read
Next == \E t \in {1,2}: Observe(t) \/ Commit(t) \/ (committed # {} /\ UNCHANGED <<read, committed, aborted>>)
Serializable == committed # {1,2}
====
